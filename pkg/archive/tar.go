package archive

import (
	"archive/tar"
	"compress/gzip"
	"context"
	"io"
	"os"
	"path/filepath"
	"strings"
)

type TarExtractor struct{}

func (t *TarExtractor) Name() string { return "TAR" }
func (t *TarExtractor) CanHandle(path string) bool {
	f, err := os.Open(path)
	if err == nil {
		defer f.Close()
		var b [512]byte
		n, _ := f.Read(b[:])
		if n >= 262 && string(b[257:262]) == "ustar" {
			return true
		}
		if n >= 2 && b[0] == 0x1f && b[1] == 0x8b {
			return true
		}
	}
	ext := strings.ToLower(filepath.Ext(path))
	return ext == ".tar" || ext == ".tgz" || ext == ".gz"
}
func (t *TarExtractor) Extract(ctx context.Context, path string, opts ExtractOptions) ([]ExtractedFile, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	var magic [2]byte
	_, err = io.ReadFull(f, magic[:])
	if err != nil {
		return nil, err
	}
	if _, err = f.Seek(0, 0); err != nil {
		return nil, err
	}
	var reader io.Reader = f
	if magic[0] == 0x1f && magic[1] == 0x8b {
		gz, err := gzip.NewReader(f)
		if err != nil {
			return nil, err
		}
		defer gz.Close()
		// Treat gzip as a single member; scanner recursively identifies a contained TAR.
		ex, err := newBudget(opts).extract(ctx, gz, strings.TrimSuffix(filepath.Base(path), ".gz"), 0)
		if err != nil {
			return nil, err
		}
		return []ExtractedFile{ex}, nil
	}
	tr := tar.NewReader(reader)
	budget := newBudget(opts)
	var files []ExtractedFile
	for {
		if err := ctx.Err(); err != nil {
			return files, err
		}
		h, err := tr.Next()
		if err == io.EOF {
			return files, nil
		}
		if err != nil {
			return files, err
		}
		if h.Typeflag != tar.TypeReg && h.Typeflag != tar.TypeRegA {
			continue
		}
		ex, err := budget.extract(ctx, tr, h.Name, h.Size)
		if err != nil {
			return files, err
		}
		files = append(files, ex)
	}
}

package archive

import (
	"context"
	"github.com/yeka/zip"
	"os"
	"path/filepath"
	"strings"
)

type ZipExtractor struct{}

func (z *ZipExtractor) Name() string { return "ZIP" }
func (z *ZipExtractor) CanHandle(path string) bool {
	f, err := os.Open(path)
	if err == nil {
		defer f.Close()
		var b [4]byte
		n, _ := f.Read(b[:])
		if n == 4 && (string(b[:]) == "PK\x03\x04" || string(b[:]) == "PK\x05\x06") {
			return true
		}
	}
	switch strings.ToLower(filepath.Ext(path)) {
	case ".zip", ".docx", ".xlsx", ".pptx", ".docm", ".xlsm", ".pptm", ".jar", ".apk":
		return true
	}
	return false
}
func (z *ZipExtractor) Extract(ctx context.Context, path string, opts ExtractOptions) ([]ExtractedFile, error) {
	r, err := zip.OpenReader(path)
	if err != nil {
		return nil, err
	}
	defer r.Close()
	budget := newBudget(opts)
	var files []ExtractedFile
	for _, f := range r.File {
		if err := ctx.Err(); err != nil {
			return files, err
		}
		if f.FileInfo().IsDir() {
			continue
		}
		if f.IsEncrypted() {
			if opts.PasswordCallback == nil {
				return files, ErrEncrypted
			}
			pass, err := opts.PasswordCallback(path)
			if err != nil {
				return files, err
			}
			f.SetPassword(pass)
		}
		rc, err := f.Open()
		if err != nil {
			return files, err
		}
		ex, err := budget.extract(ctx, rc, f.Name, int64(f.UncompressedSize64))
		rc.Close()
		if err != nil {
			return files, err
		}
		files = append(files, ex)
	}
	return files, nil
}

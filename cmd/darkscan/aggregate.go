package main

import (
	"errors"
	"github.com/afterdarksys/darkscan/pkg/scanner"
)

// Aggregate for history/quarantine so a later clean engine cannot erase a detection.
// Engine-level results remain intact in the exported report.
func aggregateResults(results []*scanner.ScanResult) []*scanner.ScanResult {
	byPath := map[string]*scanner.ScanResult{}
	var files []*scanner.ScanResult
	for _, r := range results {
		if r == nil {
			continue
		}
		merged := byPath[r.FilePath]
		if merged == nil {
			merged = &scanner.ScanResult{FilePath: r.FilePath, ScanEngine: "Combined"}
			byPath[r.FilePath] = merged
			files = append(files, merged)
		}
		merged.Infected = merged.Infected || r.Infected
		merged.Threats = append(merged.Threats, r.Threats...)
		merged.Error = errors.Join(merged.Error, r.Error)
		if r.SHA256 != "" {
			merged.SHA256 = r.SHA256
		}
	}
	return files
}

package main

import (
	"fmt"
	"github.com/afterdarksys/darkscan/pkg/scanner"
	"time"
)

var severityRanks = map[string]int{"low": 1, "medium": 2, "high": 3, "critical": 4}

type scanOutcomeError struct {
	code    int
	message string
}

func (e *scanOutcomeError) Error() string { return e.message }
func finishScan(results []*scanner.ScanResult, duration time.Duration, scanErr error) error {
	if scanErr != nil {
		results = append(results, &scanner.ScanResult{FilePath: "[scan]", ScanEngine: "Scanner", Error: scanErr})
	}
	if outputFormat == "text" {
		printResults(results, duration)
	} else if err := ExportResults(results, ExportFormat(outputFormat), outputFile, duration); err != nil {
		return err
	}
	if scanErr != nil {
		return fmt.Errorf("scan incomplete: %w", scanErr)
	}
	found := false
	for _, r := range results {
		if r == nil {
			continue
		}
		if r.Error != nil {
			return &scanOutcomeError{1, "scan incomplete; see reported errors"}
		}
		if r.Infected {
			found = true
		}
		if failOn != "none" {
			for _, t := range r.Threats {
				if severityRank(t.Severity) >= severityRanks[failOn] {
					found = true
				}
			}
		}
	}
	if found {
		return &scanOutcomeError{2, "security findings detected"}
	}
	return nil
}

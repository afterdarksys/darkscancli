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
func scanReport(results []*scanner.ScanResult, duration time.Duration, scanErr error, directory *scanner.DirectoryStats) ScanReport {
	report := buildReport(results, duration)
	report.Directory = directory
	if scanErr != nil {
		// Operational failures are evidence, but do not represent additional files.
		report.Results = append(report.Results, ExportScanResult{FilePath: "[scan]", ScanEngine: "Scanner", Error: scanErr.Error()})
		report.Summary.Errors++
		report.Summary.Incomplete = true
	}
	return report
}

func finishScan(results []*scanner.ScanResult, duration time.Duration, scanErr error, directory *scanner.DirectoryStats, doc *receipt) error {
	if directory != nil && !directory.WalkComplete && scanErr == nil {
		scanErr = fmt.Errorf("directory walk incomplete")
	}
	report := scanReport(results, duration, scanErr, directory)
	if doc != nil {
		doc.Report = report
		if err := writeReceipt(receiptPath, signingKey, *doc); err != nil {
			return fmt.Errorf("sign scan receipt: %w", err)
		}
	}
	if outputFormat == "text" {
		printResults(report)
	} else if err := exportReport(report, ExportFormat(outputFormat), outputFile); err != nil {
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

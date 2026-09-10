package main

import (
	"errors"
	"github.com/afterdarksys/darkscan/pkg/scanner"
	"testing"
	"time"
)

func TestReportCountsFilesNotEngines(t *testing.T) {
	results := []*scanner.ScanResult{{FilePath: "a"}, {FilePath: "a", Infected: true}, {FilePath: "b"}, {FilePath: "b", Error: errors.New("failed")}, {FilePath: "c", Threats: []scanner.Threat{{Name: "advisory"}}}, nil}
	s := buildReport(results, time.Second).Summary
	if s.TotalFiles != 3 || s.InfectedFiles != 1 || s.CleanFiles != 0 || s.AdvisoryFiles != 1 || s.IncompleteFiles != 1 || s.Errors != 1 {
		t.Fatalf("bad summary: %+v", s)
	}
}
func TestCSVFormulaEscaping(t *testing.T) {
	for _, s := range []string{"=SUM(A1)", " +1", "@command", "\tbad"} {
		if csvSafe(s) != "'"+s {
			t.Fatalf("unsafe cell %q", s)
		}
	}
}

func TestAggregatePreservesDetectionAcrossEngines(t *testing.T) {
	files := aggregateResults([]*scanner.ScanResult{{FilePath: "x", Infected: true, Threats: []scanner.Threat{{Name: "match"}}}, {FilePath: "x"}, {FilePath: "x", Error: errors.New("failed")}})
	if len(files) != 1 || !files[0].Infected || files[0].Error == nil || len(files[0].Threats) != 1 {
		t.Fatalf("verdict lost: %+v", files)
	}
}

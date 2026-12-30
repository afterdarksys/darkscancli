package main

import (
	"encoding/csv"
	"encoding/json"
	"encoding/xml"
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/afterdarksys/darkscan/pkg/scanner"
)

// ExportFormat defines the supported export formats
type ExportFormat string

const (
	FormatJSON ExportFormat = "json"
	FormatCSV  ExportFormat = "csv"
	FormatXML  ExportFormat = "xml"
	FormatText ExportFormat = "text"
)

// ScanReport wraps scan results with summary information
type ScanReport struct {
	Directory    *scanner.DirectoryStats `xml:"Directory,omitempty" json:"directory,omitempty"`
	XMLName      xml.Name                `xml:"ScanReport" json:"-"`
	Summary      ScanSummary
	Results      []ExportScanResult
	GeneratedAt  time.Time
	ScanDuration string
}

// ScanSummary provides aggregate statistics
type ScanSummary struct {
	ReusedBuiltin   int    `json:"reused_builtin"`
	CompletedFiles  int    `json:"completed_files"`
	Incomplete      bool   `json:"incomplete"`
	TotalFiles      int    `xml:"TotalFiles" json:"total_files"`
	InfectedFiles   int    `xml:"InfectedFiles" json:"infected_files"`
	AdvisoryFiles   int    `xml:"AdvisoryFiles" json:"advisory_files"`
	IncompleteFiles int    `xml:"IncompleteFiles" json:"incomplete_files"`
	CleanFiles      int    `xml:"CleanFiles" json:"clean_files"`
	Errors          int    `xml:"Errors" json:"errors"`
	ScanDuration    string `xml:"ScanDuration" json:"scan_duration"`
}

// ExportScanResult is a serialization-friendly version of ScanResult
type ExportScanResult struct {
	Reused      bool           `json:"reused,omitempty" xml:"Reused,omitempty"`
	SHA256      string         `xml:"SHA256,omitempty" json:"sha256,omitempty"`
	FilePath    string         `xml:"FilePath" json:"file_path" csv:"FilePath"`
	Infected    bool           `xml:"Infected" json:"infected" csv:"Infected"`
	Threats     []ExportThreat `xml:"Threats>Threat" json:"threats"`
	ScanEngine  string         `xml:"ScanEngine" json:"scan_engine" csv:"ScanEngine"`
	Error       string         `xml:"Error,omitempty" json:"error,omitempty" csv:"Error"`
	ThreatIntel interface{}    `xml:"-" json:"threat_intel,omitempty" csv:"-"`
}

// ExportThreat is a serialization-friendly version of Threat
type ExportThreat struct {
	Name        string `xml:"Name" json:"name"`
	Severity    string `xml:"Severity" json:"severity"`
	Description string `xml:"Description,omitempty" json:"description,omitempty"`
	Engine      string `xml:"Engine" json:"engine"`
}

// ExportResults exports scan results to the specified format
func ExportResults(results []*scanner.ScanResult, format ExportFormat, outputFile string, duration time.Duration) error {
	return exportReport(buildReport(results, duration), format, outputFile)
}
func exportReport(report ScanReport, format ExportFormat, outputFile string) error {

	var output *os.File
	var err error
	if outputFile != "" && format != FormatText {
		if receiptPath != "" || definitionKey != "" || baseline != "" {
			// A report must never truncate a receipt or a trust/signing key.
			output, err = os.OpenFile(outputFile, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0600)
		} else {
			output, err = os.Create(outputFile)
		}
		if err != nil {
			return fmt.Errorf("failed to create output file: %w", err)
		}
		defer output.Close()
	} else {
		output = os.Stdout
	}

	switch format {
	case FormatJSON:
		return exportJSON(output, report)
	case FormatCSV:
		return exportCSV(output, report)
	case FormatXML:
		return exportXML(output, report)
	case FormatText:
		// Text format is handled by printResults, nothing to export
		return nil
	default:
		return fmt.Errorf("unsupported export format: %s", format)
	}
}

func buildReport(results []*scanner.ScanResult, duration time.Duration) ScanReport {
	report := ScanReport{
		GeneratedAt:  time.Now(),
		ScanDuration: duration.String(),
		Results:      make([]ExportScanResult, 0, len(results)),
	}

	type state struct{ infected, advisory, incomplete bool }
	files := map[string]state{}
	for _, r := range results {
		if r == nil {
			continue
		}
		st := files[r.FilePath]
		st.infected = st.infected || r.Infected
		st.advisory = st.advisory || len(r.Threats) > 0
		st.incomplete = st.incomplete || r.Error != nil
		files[r.FilePath] = st
		if r.Reused {
			report.Summary.ReusedBuiltin++
		}
		exportResult := ExportScanResult{
			Reused:      r.Reused,
			FilePath:    r.FilePath,
			SHA256:      r.SHA256,
			Infected:    r.Infected,
			ScanEngine:  r.ScanEngine,
			Threats:     make([]ExportThreat, 0, len(r.Threats)),
			ThreatIntel: r.ThreatIntel,
		}

		if r.Error != nil {
			exportResult.Error = r.Error.Error()
			report.Summary.Errors++
		}

		for _, t := range r.Threats {
			exportResult.Threats = append(exportResult.Threats, ExportThreat{
				Name:        t.Name,
				Severity:    t.Severity,
				Description: t.Description,
				Engine:      t.Engine,
			})
		}

		report.Results = append(report.Results, exportResult)

	}
	for _, st := range files {
		if st.incomplete {
			report.Summary.IncompleteFiles++
		}
		if st.infected {
			report.Summary.InfectedFiles++
		} else if st.advisory {
			report.Summary.AdvisoryFiles++
		} else if !st.incomplete {
			report.Summary.CleanFiles++
		}
	}
	report.Summary.TotalFiles = len(files)
	report.Summary.CompletedFiles = len(files) - report.Summary.IncompleteFiles
	report.Summary.Incomplete = report.Summary.Errors > 0

	report.Summary.ScanDuration = duration.String()

	return report
}

func exportJSON(output *os.File, report ScanReport) error {
	encoder := json.NewEncoder(output)
	encoder.SetIndent("", "  ")
	return encoder.Encode(report)
}

func exportCSV(output *os.File, report ScanReport) error {
	writer := csv.NewWriter(output)
	defer writer.Flush()

	// Write header
	header := []string{"FilePath", "Infected", "ScanEngine", "Threats", "Error"}
	if err := writer.Write(header); err != nil {
		return err
	}

	// Write data
	for _, result := range report.Results {
		infected := "false"
		if result.Infected {
			infected = "true"
		}

		// Concatenate threat names
		threatNames := ""
		for i, threat := range result.Threats {
			if i > 0 {
				threatNames += "; "
			}
			threatNames += fmt.Sprintf("%s (%s)", threat.Name, threat.Severity)
		}

		record := []string{
			csvSafe(result.FilePath),
			infected,
			csvSafe(result.ScanEngine),
			csvSafe(threatNames),
			csvSafe(result.Error),
		}

		if err := writer.Write(record); err != nil {
			return err
		}
	}

	writer.Flush()
	return writer.Error()
}

func exportXML(output *os.File, report ScanReport) error {
	encoder := xml.NewEncoder(output)
	encoder.Indent("", "  ")

	// Write XML header
	if _, err := output.WriteString(xml.Header); err != nil {
		return err
	}

	return encoder.Encode(report)
}

// Spreadsheet programs may execute cells beginning with formula metacharacters.
func csvSafe(s string) string {
	trimmed := strings.TrimLeft(s, " ")
	if trimmed != "" && strings.ContainsAny(trimmed[:1], "=+-@\t\r\n") {
		return "'" + s
	}
	return s
}
func severityRank(s string) int {
	s = strings.ToLower(s)
	if s == "suspicious" {
		return 2
	}
	return severityRanks[s]
}

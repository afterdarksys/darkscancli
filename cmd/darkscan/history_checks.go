package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"

	"github.com/afterdarksys/darkscan/pkg/builtin"
	"github.com/afterdarksys/darkscan/pkg/config"
	"github.com/afterdarksys/darkscan/pkg/darkapi"
	"github.com/afterdarksys/darkscan/pkg/scanner"
	"github.com/spf13/cobra"
)

var baseline, baselineKey string

type incrementalBuiltin struct {
	*builtin.Engine
	clean map[string]bool
}

func incremental(e *builtin.Engine, previous receipt, binary string) (scanner.Engine, error) {
	if previous.Report.Summary.Incomplete {
		return nil, fmt.Errorf("incomplete baseline receipt")
	}
	if previous.BinarySHA256 != binary || previous.DefinitionsSHA256 != e.Digest() {
		fmt.Fprintln(os.Stderr, "Scanner or definitions changed, running full Builtin checks")
		return e, nil
	}
	clean := map[string]bool{}
	for _, r := range previous.Report.Results {
		if r.ScanEngine == e.Name() && r.Error == "" && !r.Infected && len(r.Threats) == 0 && r.SHA256 != "" {
			clean[r.SHA256] = true
		}
	}
	return &incrementalBuiltin{e, clean}, nil
}

func (e *incrementalBuiltin) Scan(ctx context.Context, path string) (*scanner.ScanResult, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, fmt.Errorf("expected regular input")
	}
	h := sha256.New()
	if _, err = scanner.CopyBounded(ctx, h, f, scanner.DefaultLimits().MaxFileBytes); err != nil {
		return nil, err
	}
	hash := hex.EncodeToString(h.Sum(nil))
	if e.clean[hash] {
		return &scanner.ScanResult{ScanEngine: e.Name(), FilePath: path, SHA256: hash, Reused: true}, nil
	}
	if _, err = f.Seek(0, 0); err != nil {
		return nil, err
	}
	return e.Engine.ScanReader(ctx, f, path)
}

type historicalMatch struct {
	Path, Hash, Source string
	Names              []string
}
type retrospective struct {
	Checked int
	Matches []historicalMatch
}

func recheck(ctx context.Context, doc receipt, local *builtin.Engine, cloud *darkapi.Client, limit int) (retrospective, error) {
	out := retrospective{Matches: []historicalMatch{}}
	if doc.Report.Summary.Incomplete {
		return out, fmt.Errorf("incomplete receipt")
	}
	paths := map[string][]string{}
	for _, r := range doc.Report.Results {
		if r.ScanEngine != "Builtin" || r.Error != "" || r.Infected {
			continue
		}
		h, err := hex.DecodeString(r.SHA256)
		if err != nil || len(h) != 32 {
			return out, fmt.Errorf("invalid historical SHA-256")
		}
		paths[r.SHA256] = append(paths[r.SHA256], r.FilePath)
	}
	if cloud != nil && len(paths) > limit {
		return out, fmt.Errorf("%d unique hashes exceed request budget %d", len(paths), limit)
	}
	for hash, files := range paths {
		if err := ctx.Err(); err != nil {
			return out, err
		}
		var names []string
		source := "Builtin"
		if cloud != nil {
			source = "DarkAPI"
			v, err := cloud.HashVerdict(ctx, hash)
			if err != nil {
				return out, err
			}
			if *v.IsMalicious {
				names = v.MalwareNames
				if len(names) == 0 {
					names = []string{"KnownMaliciousHash"}
				}
			}
		} else if sig, ok := local.MatchHash(hash); ok {
			names = []string{sig.Name}
		}
		out.Checked++
		if len(names) > 0 {
			for _, path := range files {
				out.Matches = append(out.Matches, historicalMatch{path, hash, source, names})
			}
		}
	}
	return out, nil
}

func init() {
	scanCmd.Flags().StringVar(&baseline, "incremental", "", "Reuse unchanged clean Builtin results from a signed receipt")
	scanCmd.Flags().StringVar(&baselineKey, "receipt-key", "", "Trusted public key for --incremental")
	var key, defs, rules string
	var online bool
	var limit int
	cmd := &cobra.Command{Use: "retrospect RECEIPT", Short: "Recheck historical Builtin hashes using current definitions or DarkAPI", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error {
		doc, err := readReceipt(args[0], key)
		if err != nil {
			return err
		}
		var local *builtin.Engine
		var cloud *darkapi.Client
		switch {
		case online:
			if limit < 1 {
				return fmt.Errorf("positive request limit required")
			}
			cfg, e := config.Load(configPath)
			if e != nil {
				return e
			}
			cloud, err = darkapi.NewClient(cfg.DarkAPI)
		case defs != "":
			_, local, err = installedDefinitions(defs)
		case rules != "":
			local, err = builtin.LoadSignatures(rules)
		default:
			return fmt.Errorf("select --signatures, --definitions-key or --cloud-hashes")
		}
		if err != nil {
			return err
		}
		report, err := recheck(cmd.Context(), doc, local, cloud, limit)
		if err != nil {
			return err
		}
		if err = json.NewEncoder(os.Stdout).Encode(report); err != nil {
			return err
		}
		if len(report.Matches) > 0 {
			return &scanOutcomeError{2, "historical hash matches detected"}
		}
		return nil
	}}
	cmd.Flags().StringVar(&key, "receipt-key", "", "Trusted receipt public key")
	cmd.Flags().StringVar(&defs, "definitions-key", "", "Use installed signed definitions")
	cmd.Flags().StringVar(&rules, "signatures", "", "Local signature array")
	cmd.Flags().BoolVar(&online, "cloud-hashes", false, "Send historical SHA-256 hashes to DarkAPI")
	cmd.Flags().IntVar(&limit, "cloud-max-requests", 1000, "Maximum unique DarkAPI requests")
	cmd.MarkFlagsMutuallyExclusive("definitions-key", "signatures", "cloud-hashes")
	rootCmd.AddCommand(cmd)
}

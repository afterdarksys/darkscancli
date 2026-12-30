package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/signal"
	"path/filepath"
	"strings"
	"syscall"
	"time"

	"github.com/afterdarksys/darkscan/pkg/api/client"
	"golang.org/x/term"

	"github.com/afterdarksys/darkscan/internal/native"
	"github.com/afterdarksys/darkscan/pkg/builtin"
	"github.com/afterdarksys/darkscan/pkg/capa"
	"github.com/afterdarksys/darkscan/pkg/clamav"
	"github.com/afterdarksys/darkscan/pkg/config"
	"github.com/afterdarksys/darkscan/pkg/darkapi"
	"github.com/afterdarksys/darkscan/pkg/document"
	"github.com/afterdarksys/darkscan/pkg/forensics"
	"github.com/afterdarksys/darkscan/pkg/heuristics"
	"github.com/afterdarksys/darkscan/pkg/license"
	"github.com/afterdarksys/darkscan/pkg/quarantine"
	"github.com/afterdarksys/darkscan/pkg/sandbox"
	"github.com/afterdarksys/darkscan/pkg/scanner"
	"github.com/afterdarksys/darkscan/pkg/store"
	"github.com/afterdarksys/darkscan/pkg/vfs/local"
	"github.com/afterdarksys/darkscan/pkg/vfs/nfs"
	"github.com/afterdarksys/darkscan/pkg/vfs/ntfs"
	"github.com/afterdarksys/darkscan/pkg/vfs/s3"
	"github.com/afterdarksys/darkscan/pkg/viper"
	"github.com/spf13/cobra"
)

var (
	offline                              bool
	isolateNative                        bool
	standalone                           bool
	maxDirectoryFiles, maxDirectoryBytes int64
	cloudHashes                          bool
	builtinEnabled                       bool
	signaturePath                        string
	failOn                               string
	cloudMaxRequests                     int
	configPath                           string
	licensePath                          string
	outputFormat                         string
	outputFile                           string
	scanProfile                          string
	verbose                              bool
	recursive                            bool
	enableClamAV                         bool
	enableYARA                           bool
	enableCAPA                           bool
	enableViper                          bool
	enableDocument                       bool
	enableHeuristics                     bool
	enableSandbox                        bool
	autoQuarantine                       bool
	yaraRulesPath                        string
	capaRulesPath                        string
	progressMode                         bool
)

var rootCmd = &cobra.Command{
	Use:   "darkscan",
	Short: "DarkScan - Multi-engine malware scanner",
	Long: `DarkScan is an open-source CLI malware scanner that integrates multiple
detection engines including ClamAV, YARA, CAPA, and Viper framework.`,
	Version:       "1.0.0",
	SilenceUsage:  true,
	SilenceErrors: true,
}

var scanCmd = &cobra.Command{
	Use:   "scan [path]",
	Short: "Scan a file or directory",
	Args:  cobra.ExactArgs(1),
	RunE:  runScan,
}

var initCmd = &cobra.Command{
	Use:   "init",
	Short: "Initialize configuration file",
	RunE:  runInit,
}

var updateCmd = &cobra.Command{
	Use:   "update",
	Short: "Refresh ClamAV definitions using FreshClam",
	RunE:  runUpdate,
}

var versionCmd = &cobra.Command{
	Use:   "version",
	Short: "Show version information",
	Run:   runVersion,
}

var daemonCmd = &cobra.Command{
	Use:   "daemon",
	Short: "Manage DarkScan daemon",
	Long:  "Commands for managing the DarkScan daemon service",
}

var daemonStatusCmd = &cobra.Command{
	Use:   "status",
	Short: "Get daemon status",
	Long:  "Retrieve status information from the running DarkScan daemon",
	RunE:  runDaemonStatus,
}

var daemonUpdateCmd = &cobra.Command{
	Use:   "update",
	Short: "Reload daemon ClamAV definitions from disk",
	Long:  "Reload installed ClamAV definitions in the running daemon without downloading files",
	RunE:  runDaemonUpdate,
}

func init() {
	defaultConfigPath, _ := config.GetDefaultConfigPath()

	rootCmd.PersistentFlags().StringVarP(&configPath, "config", "c", defaultConfigPath, "Config file path")
	rootCmd.PersistentFlags().StringVarP(&licensePath, "license", "l", "license.json", "Commercial license file path")
	rootCmd.PersistentFlags().StringVarP(&outputFormat, "output", "o", "text", "Output format (text, json, csv, xml)")
	rootCmd.PersistentFlags().StringVar(&outputFile, "output-file", "", "Output file for export formats (default: stdout)")
	rootCmd.PersistentFlags().BoolVarP(&verbose, "verbose", "v", false, "Verbose output")

	scanCmd.Flags().BoolVar(&isolateNative, "isolate-native", false, "Run native engines in disposable child processes")
	scanCmd.Flags().BoolVar(&offline, "offline", false, "Run locally with no daemon, cloud, or remote VFS access")
	scanCmd.Flags().Int64Var(&maxDirectoryFiles, "max-directory-files", 0, "Maximum files admitted per directory tree (0 unlimited)")
	scanCmd.Flags().Int64Var(&maxDirectoryBytes, "max-directory-bytes", 0, "Maximum input bytes admitted per directory tree (0 unlimited)")
	scanCmd.Flags().BoolVar(&standalone, "standalone", false, "Run engines in this process, bypassing the daemon")
	scanCmd.Flags().BoolVar(&builtinEnabled, "builtin", true, "Enable portable offline signatures and advisory checks")
	scanCmd.Flags().StringVar(&signaturePath, "signatures", "", "Local SHA-256 signature JSON file (implies standalone)")
	scanCmd.Flags().BoolVar(&cloudHashes, "cloud-hashes", false, "Look up every scanned file SHA-256 in DarkAPI (implies standalone)")
	scanCmd.Flags().IntVar(&cloudMaxRequests, "cloud-max-requests", 1000, "Maximum DarkAPI hash requests per scan")
	scanCmd.Flags().StringVar(&failOn, "fail-on", "none", "Exit 2 for findings at this severity: low, medium, high, critical; none disables")
	scanCmd.Flags().StringVarP(&scanProfile, "profile", "p", "", "Use a scan profile (quick, thorough, forensic, safe, or custom)")
	scanCmd.Flags().BoolVarP(&recursive, "recursive", "r", true, "Scan directories recursively")
	scanCmd.Flags().BoolVar(&enableClamAV, "clamav", true, "Enable ClamAV engine")
	scanCmd.Flags().BoolVar(&enableYARA, "yara", false, "Enable YARA engine")
	scanCmd.Flags().BoolVar(&enableCAPA, "capa", false, "Enable CAPA engine")
	scanCmd.Flags().BoolVar(&enableViper, "viper", false, "Enable Viper engine")
	scanCmd.Flags().BoolVar(&enableDocument, "document", true, "Enable Document parsing engine")
	scanCmd.Flags().BoolVar(&enableHeuristics, "heuristics", true, "Enable Heuristics engine")
	scanCmd.Flags().BoolVar(&enableSandbox, "sandbox", true, "Enable Unicorn Sandbox engine")
	scanCmd.Flags().BoolVarP(&autoQuarantine, "quarantine", "q", false, "Automatically quarantine infected files")
	scanCmd.Flags().StringVar(&yaraRulesPath, "yara-rules", "", "Path to YARA rules")
	scanCmd.Flags().StringVar(&capaRulesPath, "capa-rules", "", "Path to CAPA rules")
	scanCmd.Flags().BoolVar(&progressMode, "progress", false, "Output JSON progress events to stderr for GUI integration")

	daemonCmd.AddCommand(daemonStatusCmd)
	daemonCmd.AddCommand(daemonUpdateCmd)

	rootCmd.AddCommand(scanCmd)
	rootCmd.AddCommand(initCmd)
	rootCmd.AddCommand(updateCmd)
	rootCmd.AddCommand(versionCmd)
	rootCmd.AddCommand(historyCmd)
	rootCmd.AddCommand(searchCmd)
	rootCmd.AddCommand(hashCmd)
	rootCmd.AddCommand(quarantineCmd)
	rootCmd.AddCommand(rulesCmd)
	rootCmd.AddCommand(forensicsCmd)
	rootCmd.AddCommand(profilesCmd)
	rootCmd.AddCommand(identifyCmd)
	rootCmd.AddCommand(privacyCmd)
	rootCmd.AddCommand(daemonCmd)
	rootCmd.AddCommand(intelCmd)
	rootCmd.AddCommand(packageCmd)
	rootCmd.AddCommand(identityCmd)
	rootCmd.AddCommand(osintCmd)
	rootCmd.AddCommand(memoryCmd)
	rootCmd.AddCommand(fuzzCmd)
}

func main() {
	if native.Serve() {
		return
	}
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		var outcome *scanOutcomeError
		if errors.As(err, &outcome) {
			os.Exit(outcome.code)
		}
		os.Exit(1)
	}
}

func runScan(cmd *cobra.Command, args []string) error {
	path := args[0]
	if _, ok := severityRanks[failOn]; !ok && failOn != "none" {
		return fmt.Errorf("invalid --fail-on severity")
	}
	if outputFormat != "text" && outputFormat != "json" && outputFormat != "csv" && outputFormat != "xml" {
		return fmt.Errorf("invalid output format")
	}
	if offline && cloudHashes {
		return fmt.Errorf("--offline and --cloud-hashes are mutually exclusive")
	}
	if offline && (strings.HasPrefix(path, "s3://") || strings.HasPrefix(path, "nfs://")) {
		return fmt.Errorf("remote paths are unavailable in offline mode")
	}
	if cloudMaxRequests < 1 {
		return fmt.Errorf("--cloud-max-requests must be positive")
	}

	// Load potential license file
	if err := license.Load(licensePath); err != nil {
		if verbose {
			fmt.Fprintf(os.Stderr, "Warning: Could not load license (%v). Advanced capabilities will be restricted.\n", err)
		}
	} else if verbose {
		fmt.Fprintf(os.Stderr, "Commercial license loaded (Customer: %s)\n", license.GetActive().Customer)
	}

	// Load profile if specified
	if scanProfile != "" {
		pm, err := getProfilesManager()
		if err != nil {
			return fmt.Errorf("failed to get profiles manager: %w", err)
		}

		profile, err := pm.Load(scanProfile)
		if err != nil {
			return fmt.Errorf("failed to load profile: %w", err)
		}

		// Apply profile settings (only if flags weren't explicitly set)
		if !cmd.Flags().Changed("recursive") {
			recursive = profile.Recursive
		}
		if !cmd.Flags().Changed("clamav") {
			enableClamAV = profile.EnableClamAV
		}
		if !cmd.Flags().Changed("yara") {
			enableYARA = profile.EnableYARA
		}
		if !cmd.Flags().Changed("capa") {
			enableCAPA = profile.EnableCAPA
		}
		if !cmd.Flags().Changed("viper") {
			enableViper = profile.EnableViper
		}
		if !cmd.Flags().Changed("document") {
			enableDocument = profile.EnableDocument
		}
		if !cmd.Flags().Changed("heuristics") {
			enableHeuristics = profile.EnableHeuristics
		}
		if !cmd.Flags().Changed("quarantine") {
			autoQuarantine = profile.AutoQuarantine
		}
		if !cmd.Flags().Changed("yara-rules") && profile.YARARulesPath != "" {
			yaraRulesPath = profile.YARARulesPath
		}
		if !cmd.Flags().Changed("capa-rules") && profile.CAPARulesPath != "" {
			capaRulesPath = profile.CAPARulesPath
		}

		if verbose {
			fmt.Fprintf(os.Stderr, "Using profile: %s\n", profile.Name)
		}
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}
	if cmd.Flags().Changed("isolate-native") {
		cfg.Scan.IsolateNative = isolateNative
	}
	if cmd.Flags().Changed("max-directory-files") {
		cfg.Scan.MaxDirectoryFiles = maxDirectoryFiles
	}
	if cmd.Flags().Changed("max-directory-bytes") {
		cfg.Scan.MaxDirectoryBytes = maxDirectoryBytes
	}
	if scanProfile == "" {
		if !cmd.Flags().Changed("recursive") {
			recursive = cfg.Scan.Recursive
		}
		if !cmd.Flags().Changed("yara") {
			enableYARA = cfg.YARA.Enabled
		}
		if !cmd.Flags().Changed("capa") {
			enableCAPA = cfg.CAPA.Enabled
		}
		if !cmd.Flags().Changed("viper") {
			enableViper = cfg.Viper.Enabled
		}
	}
	if offline {
		cfg.DarkAPI.Enabled = false
		cfg.FileHashes.Enabled = false
	}
	if cloudHashes {
		cfg.DarkAPI.Enabled = true
	}
	if err := cfg.Validate(); err != nil {
		return err
	}
	if (receiptPath == "") != (signingKey == "") {
		return fmt.Errorf("use --attest and --signing-key together")
	}
	if receiptPath != "" {
		if !builtinEnabled {
			return fmt.Errorf("signed receipts require Builtin")
		}
		if outputFile != "" && filepath.Clean(receiptPath) == filepath.Clean(outputFile) {
			return fmt.Errorf("receipt and report must have different destinations")
		}
		if _, err := os.Lstat(receiptPath); !os.IsNotExist(err) {
			return fmt.Errorf("receipt destination must be new")
		}
	}
	if (baseline != "") != (baselineKey != "") || (baseline != "" && !builtinEnabled) {
		return fmt.Errorf("--incremental requires --receipt-key and Builtin")
	}
	forceLocal := baseline != "" || receiptPath != "" || definitionKey != "" || offline || standalone || cloudHashes || signaturePath != ""
	if !forceLocal && needsLocalScan(cmd, cfg) {
		if !cfg.Daemon.AutoFallback {
			return fmt.Errorf("daemon cannot honor these scan options and auto_fallback is disabled; use --standalone to explicitly run locally")
		}
		fmt.Fprintln(os.Stderr, "Running locally to honor scan options unsupported by the daemon")
		forceLocal = true
	}

	// Try Daemon Connection
	daemonURL := ""
	if cfg.Daemon.DaemonEndpoint != "" {
		daemonURL = cfg.Daemon.DaemonEndpoint
	}

	// Parse timeouts from config
	requestTimeout, err := time.ParseDuration(cfg.Daemon.RequestTimeout)
	if err != nil {
		requestTimeout = 1 * time.Hour
	}
	connectTimeout, err := time.ParseDuration(cfg.Daemon.ConnectTimeout)
	if err != nil {
		connectTimeout = 3 * time.Second
	}

	var dsClient *client.Client
	var daemonErr error
	if !forceLocal {
		dsClient, daemonErr = client.NewClient(daemonURL, "", cfg.Daemon.DaemonToken, requestTimeout, connectTimeout)
	}
	if daemonErr == nil && dsClient != nil {
		if verbose {
			fmt.Fprintln(os.Stderr, "Connected to DarkScan daemon, routing scan request...")
		}

		scanStart := time.Now()

		// If it's a remote URL like S3, might want to stream it, but for MVP we send Path
		// A fully robust implementation would parse s3:// and stream the bytes, or rely on daemon to mount it
		results, directory, err := dsClient.ScanLocalWithStats(path, recursive)
		if err != nil && directory == nil {
			return fmt.Errorf("scan failed via daemon: %w", err)
		}

		return finishScan(results, time.Since(scanStart), err, directory, nil)
	} else if !forceLocal && !cfg.Daemon.AutoFallback {
		return fmt.Errorf("daemon not found and auto_fallback is disabled: %v", daemonErr)
	}

	if verbose && !forceLocal {
		fmt.Fprintf(os.Stderr, "Daemon connect failed (%v), falling back to standalone engine initialization...\n", daemonErr)
	}

	s := scanner.New()
	s.SetExtensionFilters(cfg.Scan.IncludeExtensions, cfg.Scan.ExcludeExtensions)
	limits := scanner.DefaultLimits()
	limits.Workers = cfg.Scan.Threads
	limits.MaxDirectoryFiles = cfg.Scan.MaxDirectoryFiles
	limits.MaxDirectoryBytes = cfg.Scan.MaxDirectoryBytes
	if cfg.Scan.MaxFileSize > 0 {
		limits.MaxFileBytes = cfg.Scan.MaxFileSize
	}
	if err := s.SetLimits(limits); err != nil {
		return err
	}
	if definitionKey != "" && signaturePath != "" {
		return fmt.Errorf("choose --definitions-key or --signatures")
	}
	var doc *receipt
	var digest string
	if receiptPath != "" || baseline != "" {
		var e error
		digest, e = binaryDigest()
		if e != nil {
			return e
		}
	}
	if receiptPath != "" {
		doc = &receipt{Version: rootCmd.Version, BinarySHA256: digest, Target: path, Limits: limits, Recursive: recursive, Offline: offline, IsolateNative: cfg.Scan.IsolateNative, AutoQuarantine: autoQuarantine, IncludeExtensions: cfg.Scan.IncludeExtensions, ExcludeExtensions: cfg.Scan.ExcludeExtensions, FailOn: failOn}
	}
	if builtinEnabled {
		be := builtin.New()
		if definitionKey != "" {
			var b bundle
			b, be, err = installedDefinitions(definitionKey)
			if doc != nil {
				doc.DefinitionsVersion = b.Version
			}
			if err != nil {
				return err
			}
		}
		if signaturePath != "" {
			be, err = builtin.LoadSignatures(signaturePath)
			if err != nil {
				return err
			}
		}
		if doc != nil {
			doc.DefinitionsSHA256 = be.Digest()
		}
		var effective scanner.Engine = be
		if baseline != "" {
			prior, e := readReceipt(baseline, baselineKey)
			if e != nil {
				return e
			}
			effective, e = incremental(be, prior, digest)
			if e != nil {
				return e
			}
		}
		s.RegisterEngine(effective)
	} else if signaturePath != "" || definitionKey != "" {
		return fmt.Errorf("definitions require --builtin")
	}
	if cloudHashes {
		dac, err := darkapi.NewClient(cfg.DarkAPI)
		if err != nil {
			return err
		}
		engine, err := darkapi.NewHashEngine(dac, cloudMaxRequests)
		if err != nil {
			return err
		}
		s.RegisterEngine(engine)
	}

	// Optional DarkAPI.io threat-intel enrichment: for infected files only,
	// look up the SHA-256 hash and attach the result. Best-effort, never fatal.
	if !cloudHashes && cfg.DarkAPI.Enabled && cfg.DarkAPI.Features.HashLookup {
		if dac, derr := darkapi.NewClient(cfg.DarkAPI); derr == nil {
			s.SetThreatIntelEnricher(func(ctx context.Context, hash string) (interface{}, error) {
				return dac.LookupHash(ctx, hash)
			})
			if verbose {
				fmt.Fprintln(os.Stderr, "DarkAPI.io threat-intel enrichment enabled")
			}
		} else if verbose {
			fmt.Fprintf(os.Stderr, "Warning: DarkAPI enrichment disabled: %v\n", derr)
		}
	}

	// VFS Storage Provider Route Setup
	if strings.HasPrefix(path, "s3://") {
		parts := strings.SplitN(strings.TrimPrefix(path, "s3://"), "/", 2)
		bucket := parts[0]
		key := ""
		if len(parts) > 1 {
			key = parts[1]
		}
		fs, err := s3.New(context.Background(), bucket)
		if err != nil {
			return fmt.Errorf("failed to setup s3 vfs: %w", err)
		}
		s.SetVFS(fs)
		path = key // Update path correctly
		fmt.Fprintf(os.Stderr, "Connected to AWS S3 bucket: %s\n", bucket)
	} else if strings.HasPrefix(path, "nfs://") {
		parts := strings.SplitN(strings.TrimPrefix(path, "nfs://"), "/", 2)
		host := parts[0]
		mount := "/"
		if len(parts) > 1 {
			mount = "/" + parts[1]
		}
		fs, err := nfs.New(host, mount)
		if err != nil {
			return fmt.Errorf("failed to setup nfs vfs: %w", err)
		}
		s.SetVFS(fs)
		path = "/" // Root of the mount
		fmt.Fprintf(os.Stderr, "Connected to NFS Target: %s@%s\n", mount, host)
	} else if strings.HasPrefix(path, "ntfs://") {
		imgPath := strings.TrimPrefix(path, "ntfs://")
		part, err := local.NewPartition(imgPath)
		if err != nil {
			return fmt.Errorf("failed to open ntfs source: %w", err)
		}
		fs, err := ntfs.New(part)
		if err != nil {
			return fmt.Errorf("failed to setup ntfs vfs: %w", err)
		}
		s.SetVFS(fs)
		path = "/"
		fmt.Fprintf(os.Stderr, "Connected to NTFS Raw Partition: %s\n", imgPath)
	} else {
		s.SetVFS(local.New())
	}

	s.SetPasswordCallback(func(p string) (string, error) {
		fmt.Fprintf(os.Stderr, "\n[SECURE PROMPT] Encrypted volume/archive detected (%s)\n", path)
		fmt.Fprint(os.Stderr, "Enter decryption password: ")
		bytePassword, err := term.ReadPassword(int(os.Stdin.Fd()))
		fmt.Fprintln(os.Stderr)
		if err != nil {
			return "", err
		}
		return string(bytePassword), nil
	})

	if enableDocument {
		if verbose {
			fmt.Fprintln(os.Stderr, "Initializing Document engine...")
		}
		docEngine := document.New()
		s.RegisterEngine(docEngine)
		defer docEngine.Close()
	}

	requireClamAV := cmd.Flags().Changed("clamav") || scanProfile != ""
	if enableClamAV && (cfg.ClamAV.Enabled || requireClamAV) {
		if verbose {
			fmt.Fprintln(os.Stderr, "Initializing ClamAV engine...")
		}
		clamavEngine, err := native.New(cmd.Context(), "ClamAV", cfg.ClamAV.DatabasePath, cfg.Scan.IsolateNative, cfg.Scan.NativeTimeout, cfg.Scan.NativeMemory)
		if err != nil {
			if requireClamAV || cfg.Scan.IsolateNative {
				return fmt.Errorf("ClamAV requested but unavailable: %w", err)
			}
			fmt.Fprintf(os.Stderr, "Warning: Failed to initialize ClamAV: %v\n", err)
		} else {
			s.RegisterEngine(clamavEngine)
			defer clamavEngine.Close()
		}
	}

	if enableYARA {
		rulesPath := yaraRulesPath
		if rulesPath == "" {
			rulesPath = cfg.YARA.RulesPath
		}
		if rulesPath == "" {
			return fmt.Errorf("YARA requested but no rules configured")
		}
		if rulesPath != "" {
			if verbose {
				fmt.Fprintln(os.Stderr, "Initializing YARA engine...")
			}
			yaraEngine, err := native.New(cmd.Context(), "YARA", rulesPath, cfg.Scan.IsolateNative, cfg.Scan.NativeTimeout, cfg.Scan.NativeMemory)
			if err != nil {
				return fmt.Errorf("YARA requested but unavailable: %w", err)
			} else {
				s.RegisterEngine(yaraEngine)
				defer yaraEngine.Close()
			}
		}
	}

	if enableCAPA {
		if verbose {
			fmt.Fprintln(os.Stderr, "Initializing CAPA engine...")
		}
		capaRules := capaRulesPath
		if capaRules == "" {
			capaRules = cfg.CAPA.RulesPath
		}
		capaEngine, err := capa.New(cfg.CAPA.ExePath, capaRules)
		if err != nil {
			return fmt.Errorf("CAPA requested but unavailable: %w", err)
		} else {
			s.RegisterEngine(capaEngine)
			defer capaEngine.Close()
		}
	}

	if enableViper {
		if verbose {
			fmt.Fprintln(os.Stderr, "Initializing Viper engine...")
		}
		viperEngine, err := viper.New(cfg.Viper.ExePath)
		if err != nil {
			return fmt.Errorf("Viper requested but unavailable: %w", err)
		} else {
			viperEngine.SetProject(cfg.Viper.ProjectName)
			s.RegisterEngine(viperEngine)
			defer viperEngine.Close()
		}
	}

	if enableHeuristics {
		if verbose {
			fmt.Fprintln(os.Stderr, "Initializing Heuristics engine...")
		}
		heuristicsEngine := heuristics.New()
		s.RegisterEngine(heuristicsEngine)
		defer heuristicsEngine.Close()
	}

	if enableSandbox && !sandbox.Available() && cmd.Flags().Changed("sandbox") {
		return fmt.Errorf("sandbox requested but unavailable in this build")
	}
	if enableSandbox && (cfg.Sandbox.Enabled || cmd.Flags().Changed("sandbox")) && sandbox.Available() {
		if verbose {
			fmt.Fprintln(os.Stderr, "Initializing Unicorn Sandbox engine...")
		}
		sandboxEngine, err := native.New(cmd.Context(), "UnicornSandbox", "", cfg.Scan.IsolateNative, cfg.Scan.NativeTimeout, cfg.Scan.NativeMemory)
		if err != nil {
			return err
		}
		s.RegisterEngine(sandboxEngine)
		defer sandboxEngine.Close()
	}

	if doc != nil {
		doc.Engines = s.EngineNames()
	}
	ctx, cancel := signal.NotifyContext(cmd.Context(), os.Interrupt, syscall.SIGTERM)
	defer cancel()

	db, dbErr := store.New(getStorePath())
	if dbErr == nil {
		db.Cleanup(6)
		defer db.Close()
	}

	startTime := time.Now()
	var results []*scanner.ScanResult
	var directory *scanner.DirectoryStats

	var info os.FileInfo
	var statErr error
	if s.FS != nil {
		info, statErr = s.FS.Stat(path)
	} else {
		info, statErr = os.Stat(path)
	}

	if statErr != nil {
		return finishScan(nil, time.Since(startTime), fmt.Errorf("failed to access path: %w", statErr), nil, doc)
	}

	if info.IsDir() {
		if verbose {
			fmt.Fprintf(os.Stderr, "Scanning directory: %s (recursive: %v)\n", path, recursive)
		}
		var stats scanner.DirectoryStats
		results, stats, err = s.ScanDirectoryWithStats(ctx, path, recursive)
		directory = &stats
	} else {
		if verbose {
			fmt.Fprintf(os.Stderr, "Scanning file: %s\n", path)
		}
		results, err = s.ScanFile(ctx, path)
	}

	scanErr := err

	duration := time.Since(startTime)

	// Quarantine does not depend on optional SQLite history availability.
	var qm *quarantine.Manager
	if autoQuarantine {
		dir, e := config.GetDarkscanDir()
		if e == nil {
			qm, e = quarantine.New(filepath.Join(dir, "quarantine"))
		}
		if e != nil {
			scanErr = errors.Join(scanErr, fmt.Errorf("initialize quarantine: %w", e))
		}
	}
	for _, r := range aggregateResults(results) {
		var names []string
		for _, threat := range r.Threats {
			names = append(names, threat.Name)
		}
		if db != nil && r.Error == nil {
			// Hash and analyze once per file, after combining all engine verdicts.
			feats, e := forensics.NewAnalyzer(100).Analyze(r.FilePath)
			if e == nil {
				r.SHA256 = feats.SHA256
				db.UpdateHashCache(store.HashCacheEntry{Hash: feats.SHA256, MD5: feats.MD5, SHA1: feats.SHA1, SHA256: feats.SHA256, FileSize: feats.Size, Infected: r.Infected, Threats: strings.Join(names, ",")})
			}
			db.RecordScan(store.ScanRecord{FilePath: r.FilePath, Infected: r.Infected, Threats: strings.Join(names, ","), ScanTime: time.Now(), FileHash: r.SHA256})
		}
		if qm != nil && r.Infected {
			if _, e := qm.Quarantine(r.FilePath, names, "Combined scanner verdict"); e != nil {
				scanErr = errors.Join(scanErr, fmt.Errorf("quarantine %s: %w", r.FilePath, e))
			}
		}
	}

	return finishScan(results, duration, scanErr, directory, doc)
}

func runInit(cmd *cobra.Command, args []string) error {
	if configPath == "" {
		var err error
		configPath, err = config.GetDefaultConfigPath()
		if err != nil {
			return fmt.Errorf("failed to determine config path: %w", err)
		}
	}

	if _, err := os.Stat(configPath); err == nil {
		return fmt.Errorf("config file already exists at %s", configPath)
	}

	if err := config.InitConfig(configPath); err != nil {
		return fmt.Errorf("failed to initialize config: %w", err)
	}

	fmt.Printf("Configuration file created at: %s\n", configPath)
	fmt.Println("\nEdit this file to customize your scan settings.")

	return nil
}

// The daemon request carries only path and recursion. Keep output and
// threshold flags client-side, but never silently discard engine settings.
func needsLocalScan(cmd *cobra.Command, cfg *config.Config) bool {
	if cfg.Scan.IsolateNative || cmd.Flags().Changed("isolate-native") || cfg.Scan.MaxDirectoryFiles > 0 || cfg.Scan.MaxDirectoryBytes > 0 || cfg.Viper.Enabled || len(cfg.Scan.IncludeExtensions)+len(cfg.Scan.ExcludeExtensions) > 0 {
		return true
	}
	for _, flag := range []string{"max-directory-files", "max-directory-bytes", "config", "profile", "builtin", "clamav", "yara", "capa", "viper", "document", "heuristics", "sandbox", "quarantine", "yara-rules", "capa-rules", "progress"} {
		if cmd.Flags().Changed(flag) {
			return true
		}
	}
	return false
}

func runUpdate(cmd *cobra.Command, args []string) error {
	cfg, err := loadConfig()
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	if !cfg.ClamAV.Enabled {
		return fmt.Errorf("ClamAV disabled in configuration")
	}
	if err := clamav.RefreshDefinitions(cmd.Context(), cfg.ClamAV.DatabasePath, os.Stderr); err != nil {
		return err
	}
	engine, err := clamav.New(cfg.ClamAV.DatabasePath)
	if err != nil {
		return fmt.Errorf("load refreshed definitions: %w", err)
	}
	defer engine.Close()
	fmt.Println("ClamAV definitions refreshed and loaded successfully")
	return nil
}

func runVersion(cmd *cobra.Command, args []string) {
	fmt.Printf("DarkScan v%s\n", rootCmd.Version)
	fmt.Println("\nIntegrated Engines:")

	clamavVersion := clamav.GetVersion()
	fmt.Printf("  ClamAV: %s\n", clamavVersion)

	if capaVersion, err := capa.GetVersion(); err == nil {
		fmt.Printf("  CAPA: %s\n", capaVersion)
	} else {
		fmt.Printf("  CAPA: not installed\n")
	}

	fmt.Printf("  YARA: go-yara/v4\n")
	fmt.Printf("  Viper: Framework integration\n")
}

func loadConfig() (*config.Config, error) {
	if configPath == "" {
		var err error
		configPath, err = config.GetDefaultConfigPath()
		if err != nil {
			return nil, err
		}
	}

	cfg, err := config.Load(configPath)
	if err != nil {
		return nil, err
	}

	if err := cfg.Validate(); err != nil {
		return nil, fmt.Errorf("invalid config: %w", err)
	}

	return cfg, nil
}

type JSONThreat struct {
	Engine      string `json:"engine"`
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
}

type JSONFileResult struct {
	FilePath string       `json:"file_path"`
	Infected bool         `json:"infected"`
	Threats  []JSONThreat `json:"threats,omitempty"`
	Error    string       `json:"error,omitempty"`
}

type JSONScanOutput struct {
	Summary struct {
		TotalFiles    int    `json:"total_files"`
		InfectedFiles int    `json:"infected_files"`
		CleanFiles    int    `json:"clean_files"`
		Errors        int    `json:"errors"`
		ScanDuration  string `json:"scan_duration"`
	} `json:"summary"`
	Results []JSONFileResult `json:"results"`
}

func printResults(report ScanReport) {
	threatsByFile := make(map[string][]ExportThreat)
	for _, result := range report.Results {
		if result.Error != "" {
			fmt.Fprintf(os.Stderr, "%s [%s]: %s\n", result.FilePath, result.ScanEngine, result.Error)
		}
		if len(result.Threats) > 0 {
			threatsByFile[result.FilePath] = append(threatsByFile[result.FilePath], result.Threats...)
		}
	}
	fmt.Println(strings.Repeat("=", 70))
	fmt.Println("SCAN RESULTS")
	fmt.Println(strings.Repeat("=", 70))

	if len(threatsByFile) > 0 {
		fmt.Println("\nFINDINGS (DETECTIONS AND ADVISORIES):")
		for filePath, threats := range threatsByFile {
			fmt.Printf("\n[!] %s\n", filePath)
			for _, threat := range threats {
				fmt.Printf("    ├─ Engine: %s\n", threat.Engine)
				fmt.Printf("    ├─ Threat: %s\n", threat.Name)
				fmt.Printf("    ├─ Severity: %s\n", strings.ToUpper(threat.Severity))
				fmt.Printf("    └─ Description: %s\n", threat.Description)
			}
		}
	}

	fmt.Println("\n" + strings.Repeat("-", 70))
	fmt.Println("SUMMARY")
	fmt.Println(strings.Repeat("-", 70))
	summary := report.Summary
	if d := report.Directory; d != nil {
		fmt.Printf("Regular files seen: %d  Queued: %d (%d bytes)  Filtered: %d\n", d.RegularFiles, d.Submitted, d.SubmittedBytes, d.Filtered)
		fmt.Printf("Non-regular entries: %d  Subdirectories pruned: %d  Walk complete: %t\n", d.NonRegular, d.PrunedDirectories, d.WalkComplete)
	}
	fmt.Printf("Report paths:    %d\n", summary.TotalFiles)
	fmt.Printf("Builtin reused:  %d\n", summary.ReusedBuiltin)
	fmt.Printf("Completed paths: %d\n", summary.CompletedFiles)
	fmt.Printf("Scan incomplete: %t\n", summary.Incomplete)
	fmt.Printf("Threats found:   %d\n", summary.InfectedFiles)
	fmt.Printf("No findings:     %d\n", summary.CleanFiles)
	fmt.Printf("Advisory files:  %d\n", summary.AdvisoryFiles)
	fmt.Printf("Incomplete paths: %d\n", summary.IncompleteFiles)
	fmt.Printf("Errors:          %d\n", summary.Errors)
	fmt.Printf("Scan duration:   %s\n", report.ScanDuration)
	fmt.Println(strings.Repeat("=", 70))
}

func printJSONResults(results []*scanner.ScanResult, duration time.Duration) {
	output := JSONScanOutput{}
	output.Results = make([]JSONFileResult, 0)

	infected := 0
	clean := 0
	errors := 0

	for _, result := range results {
		fileResult := JSONFileResult{
			FilePath: result.FilePath,
			Infected: result.Infected,
		}

		if result.Error != nil {
			errors++
			fileResult.Error = result.Error.Error()
		} else if result.Infected {
			infected++
			fileResult.Threats = make([]JSONThreat, 0, len(result.Threats))
			for _, threat := range result.Threats {
				fileResult.Threats = append(fileResult.Threats, JSONThreat{
					Engine:      threat.Engine,
					Name:        threat.Name,
					Severity:    threat.Severity,
					Description: threat.Description,
				})
			}
		} else {
			clean++
		}

		output.Results = append(output.Results, fileResult)
	}

	output.Summary.TotalFiles = len(results)
	output.Summary.InfectedFiles = infected
	output.Summary.CleanFiles = clean
	output.Summary.Errors = errors
	output.Summary.ScanDuration = duration.Round(time.Millisecond).String()

	jsonData, err := json.MarshalIndent(output, "", "  ")
	if err != nil {
		fmt.Fprintf(os.Stderr, "Error encoding JSON: %v\n", err)
		os.Exit(1)
	}

	fmt.Println(string(jsonData))
}

func runDaemonStatus(cmd *cobra.Command, args []string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	// Parse timeouts from config
	requestTimeout, err := time.ParseDuration(cfg.Daemon.RequestTimeout)
	if err != nil {
		requestTimeout = 1 * time.Hour
	}
	connectTimeout, err := time.ParseDuration(cfg.Daemon.ConnectTimeout)
	if err != nil {
		connectTimeout = 3 * time.Second
	}

	dsClient, err := client.NewClient(cfg.Daemon.DaemonEndpoint, "", cfg.Daemon.DaemonToken, requestTimeout, connectTimeout)
	if err != nil {
		return fmt.Errorf("failed to connect to daemon: %w", err)
	}

	status, err := dsClient.GetStatus()
	if err != nil {
		return fmt.Errorf("failed to get status: %w", err)
	}

	// Pretty print the status
	fmt.Printf("Daemon Status: %s\n", status.Status)
	fmt.Printf("Version: %s\n", status.Version)
	fmt.Printf("Uptime: %s\n", status.Uptime)
	fmt.Printf("\nEngines:\n")
	for _, engine := range status.Engines {
		fmt.Printf("  - %s: ", engine.Name)
		if engine.Enabled {
			fmt.Printf("enabled")
			if engine.Version != "" {
				fmt.Printf(" (version: %s)", engine.Version)
			}
			if engine.LastUpdate != "" {
				fmt.Printf(" [last update: %s]", engine.LastUpdate)
			}
			fmt.Println()
		} else {
			fmt.Println("disabled")
		}
	}

	return nil
}

func runDaemonUpdate(cmd *cobra.Command, args []string) error {
	cfg, err := config.Load(configPath)
	if err != nil {
		return fmt.Errorf("failed to load config: %w", err)
	}

	// Parse timeouts from config
	requestTimeout, err := time.ParseDuration(cfg.Daemon.RequestTimeout)
	if err != nil {
		requestTimeout = 1 * time.Hour
	}
	connectTimeout, err := time.ParseDuration(cfg.Daemon.ConnectTimeout)
	if err != nil {
		connectTimeout = 3 * time.Second
	}

	dsClient, err := client.NewClient(cfg.Daemon.DaemonEndpoint, "", cfg.Daemon.DaemonToken, requestTimeout, connectTimeout)
	if err != nil {
		return fmt.Errorf("failed to connect to daemon: %w", err)
	}

	fmt.Println("Triggering daemon engine update...")
	if err := dsClient.TriggerUpdate(); err != nil {
		return fmt.Errorf("update failed: %w", err)
	}

	fmt.Println("Daemon ClamAV definitions reloaded from disk")
	return nil
}

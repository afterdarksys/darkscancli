package main

import (
	"context"
	"fmt"
	"github.com/afterdarksys/darkscan/pkg/builtin"
	"log"
	"os"
	"os/signal"
	"syscall"
	"time"

	"github.com/afterdarksys/darkscan/internal/native"
	"github.com/afterdarksys/darkscan/pkg/api/server"
	"github.com/afterdarksys/darkscan/pkg/capa"
	"github.com/afterdarksys/darkscan/pkg/clamav"
	"github.com/afterdarksys/darkscan/pkg/config"
	"github.com/afterdarksys/darkscan/pkg/document"
	"github.com/afterdarksys/darkscan/pkg/heuristics"
	"github.com/afterdarksys/darkscan/pkg/license"
	"github.com/afterdarksys/darkscan/pkg/sandbox"
	"github.com/afterdarksys/darkscan/pkg/scanner"
	"github.com/spf13/cobra"
)

var (
	configPath  string
	licensePath string
	listenAddr  string
	unixSocket  string
	scanRoot    string
	tlsCert     string
	tlsKey      string
)

var rootCmd = &cobra.Command{
	Use:   "darkscand",
	Short: "DarkScan Daemon - Persistent scanning server",
	RunE:  runServer,
}

func init() {
	defaultConfigPath, _ := config.GetDefaultConfigPath()
	rootCmd.PersistentFlags().StringVarP(&configPath, "config", "c", defaultConfigPath, "Config file path")
	rootCmd.PersistentFlags().StringVar(&licensePath, "license", "/etc/darkscan/license.json", "Commercial license file path")
	rootCmd.PersistentFlags().StringVarP(&listenAddr, "listen", "l", "", "TLS TCP address to listen on (disabled by default)")
	rootCmd.PersistentFlags().StringVarP(&unixSocket, "socket", "s", "/tmp/darkscand.sock", "Unix socket path to listen on")
	rootCmd.PersistentFlags().StringVar(&scanRoot, "scan-root", "", "Required directory boundary for daemon-local scans")
	rootCmd.PersistentFlags().StringVar(&tlsCert, "tls-cert", "", "PEM certificate for TCP listener")
	rootCmd.PersistentFlags().StringVar(&tlsKey, "tls-key", "", "PEM private key for TCP listener")
}

func main() {
	if native.Serve() {
		return
	}
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintf(os.Stderr, "Error: %v\n", err)
		os.Exit(1)
	}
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

func runServer(cmd *cobra.Command, args []string) error {
	log.Println("Initializing DarkScan Daemon...")
	cfg, err := loadConfig()
	if err != nil {
		return fmt.Errorf("config error: %w", err)
	}
	if cfg.Daemon.DaemonToken == "" {
		return fmt.Errorf("daemon.daemon_token is required")
	}
	if scanRoot == "" {
		return fmt.Errorf("--scan-root is required")
	}

	if err := license.Load(licensePath); err != nil {
		log.Printf("Notice: No valid commercial license found at %s. Running in community mode.", licensePath)
	} else {
		log.Printf("Commercial license loaded (Customer: %s)", license.GetActive().Customer)
	}

	// Create root context for the server lifecycle
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	// Initialize the engine once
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
	var reload func(context.Context) error
	s.RegisterEngine(builtin.New())

	// Document
	docEngine := document.New()
	s.RegisterEngine(docEngine)
	defer docEngine.Close()

	// ClamAV
	if cfg.ClamAV.Enabled {
		clamavEngine, err := native.New(ctx, "ClamAV", cfg.ClamAV.DatabasePath, cfg.Scan.IsolateNative, cfg.Scan.NativeTimeout, cfg.Scan.NativeMemory)
		if err == nil {
			s.RegisterEngine(clamavEngine)
			reload = clamavEngine.Update
			defer clamavEngine.Close()

			// Background Updater Ticker
			if cfg.ClamAV.AutoUpdate && cfg.ClamAV.MirrorURL != "" {
				interval, err := time.ParseDuration(cfg.ClamAV.UpdateInterval)
				if err != nil || interval <= 0 {
					interval = 4 * time.Hour
				}

				go func() {
					ticker := time.NewTicker(interval)
					defer ticker.Stop()

					log.Printf("Started ClamAV definition auto-updater (Interval: %s, Mirror: %s)", interval, cfg.ClamAV.MirrorURL)

					for {
						select {
						case <-ctx.Done():
							return
						case <-ticker.C:
							log.Println("Checking for ClamAV definition updates from mirror...")
							err := clamav.UpdateFromMirror(cfg.ClamAV.MirrorURL, cfg.ClamAV.DatabasePath)
							if err != nil {
								log.Printf("Mirror update failed: %v", err)
							} else {
								log.Println("Database updated on disk, triggering engine hot-reload...")
								if reloadErr := clamavEngine.Update(ctx); reloadErr != nil {
									log.Printf("Hot-reload error: %v", reloadErr)
								} else {
									log.Println("Engines successfully hot-reloaded with new definitions.")
								}
							}
						}
					}
				}()
			}
		} else {
			if cfg.Scan.IsolateNative {
				return err
			}
			log.Printf("Warning: Failed to initialize ClamAV: %v", err)
		}
	}

	// YARA
	if cfg.YARA.Enabled {
		yaraEngine, err := native.New(ctx, "YARA", cfg.YARA.RulesPath, cfg.Scan.IsolateNative, cfg.Scan.NativeTimeout, cfg.Scan.NativeMemory)
		if err == nil {
			s.RegisterEngine(yaraEngine)
			defer yaraEngine.Close()
		} else {
			if cfg.Scan.IsolateNative {
				return err
			}
			log.Printf("Warning: Failed to initialize YARA: %v", err)
		}
	}

	// CAPA
	if cfg.CAPA.Enabled {
		capaEngine, err := capa.New(cfg.CAPA.ExePath, cfg.CAPA.RulesPath)
		if err == nil {
			s.RegisterEngine(capaEngine)
			defer capaEngine.Close()
		} else {
			log.Printf("Warning: Failed to initialize CAPA: %v", err)
		}
	}

	// Heuristics
	heuristicsEngine := heuristics.New()
	s.RegisterEngine(heuristicsEngine)
	defer heuristicsEngine.Close()

	// Sandbox
	if cfg.Sandbox.Enabled && sandbox.Available() {
		sandboxEngine, err := native.New(ctx, "UnicornSandbox", "", cfg.Scan.IsolateNative, cfg.Scan.NativeTimeout, cfg.Scan.NativeMemory)
		if err != nil {
			return err
		}
		s.RegisterEngine(sandboxEngine)
		defer sandboxEngine.Close()
	}

	log.Println("Scanning engines initialized and loaded into memory.")

	// Start server
	srv := server.NewServer(s, listenAddr, unixSocket, cfg.Daemon.MaxUploadSizeMB).
		WithAuthToken(cfg.Daemon.DaemonToken).
		WithScanRoot(scanRoot).WithDefinitionReload(reload)
	if listenAddr != "" {
		srv = srv.WithTLS(tlsCert, tlsKey)
	}

	errChan := make(chan error, 1)
	go func() {
		errChan <- srv.Start()
	}()

	sigChan := make(chan os.Signal, 1)
	signal.Notify(sigChan, os.Interrupt, syscall.SIGTERM)

	select {
	case err := <-errChan:
		cancel() // Cancel context on error
		return fmt.Errorf("server error: %w", err)
	case sig := <-sigChan:
		log.Printf("Received signal %v, initiating graceful shutdown...", sig)
		cancel() // Cancel context on shutdown
		return srv.Stop()
	}
}

package main

import (
	"crypto/ed25519"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	"github.com/afterdarksys/darkscan/internal/signed"
	"github.com/afterdarksys/darkscan/pkg/builtin"
	"github.com/afterdarksys/darkscan/pkg/config"
	"github.com/spf13/cobra"
)

type bundle struct {
	Version uint64
	Expires time.Time
	Rules   []byte
}

const maxBundle = 8 << 20

var definitionKey string

func verifyBundle(pub ed25519.PublicKey, data []byte) (bundle, *builtin.Engine, error) {
	var b bundle
	if err := signed.Verify(pub, signed.Definitions, data, &b); err != nil {
		return b, nil, err
	}
	if b.Version == 0 || !b.Expires.After(time.Now()) {
		return b, nil, fmt.Errorf("expired or invalid definition version")
	}
	e, err := builtin.ParseSignatures(b.Rules)
	return b, e, err
}

func latestVersion(dir string) (uint64, error) {
	entries, err := os.ReadDir(dir)
	if os.IsNotExist(err) {
		return 0, nil
	}
	if err != nil {
		return 0, err
	}
	var latest uint64
	for _, entry := range entries {
		if !strings.HasSuffix(entry.Name(), ".bundle") {
			continue
		}
		n, err := strconv.ParseUint(strings.TrimSuffix(entry.Name(), ".bundle"), 10, 64)
		if err != nil {
			return 0, err
		}
		latest = max(latest, n)
	}
	return latest, nil
}

func bundleDir(pub ed25519.PublicKey) (string, error) {
	home, err := config.GetDarkscanDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, "definitions", signed.Fingerprint(pub)), nil
}

func installedDefinitions(key string) (bundle, *builtin.Engine, error) {
	pub, err := signed.Public(key)
	if err != nil {
		return bundle{}, nil, err
	}
	dir, err := bundleDir(pub)
	if err != nil {
		return bundle{}, nil, err
	}
	n, err := latestVersion(dir)
	if err != nil {
		return bundle{}, nil, err
	}
	if n == 0 {
		return bundle{}, nil, fmt.Errorf("no installed definitions for this key")
	}
	data, err := signed.Read(filepath.Join(dir, fmt.Sprintf("%d.bundle", n)), maxBundle)
	if err != nil {
		return bundle{}, nil, err
	}
	b, e, err := verifyBundle(pub, data)
	if err == nil && b.Version != n {
		err = fmt.Errorf("definition version mismatch")
	}
	return b, e, err
}

func fetchBundle(cmd *cobra.Command, source string) ([]byte, error) {
	if !strings.Contains(source, "://") {
		return signed.Read(source, maxBundle)
	}
	u, err := url.Parse(source)
	if err != nil || u.Scheme != "https" || u.User != nil {
		return nil, fmt.Errorf("expected local bundle or HTTPS URL")
	}
	req, err := http.NewRequestWithContext(cmd.Context(), http.MethodGet, source, nil)
	if err != nil {
		return nil, err
	}
	client := http.Client{Timeout: time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("bundle download HTTP %d", resp.StatusCode)
	}
	data, err := io.ReadAll(io.LimitReader(resp.Body, maxBundle+1))
	if len(data) > maxBundle {
		return nil, fmt.Errorf("bundle too large")
	}
	return data, err
}

func installBundle(key string, data []byte) error {
	pub, err := signed.Public(key)
	if err != nil {
		return err
	}
	b, _, err := verifyBundle(pub, data)
	if err != nil {
		return err
	}
	dir, err := bundleDir(pub)
	if err != nil {
		return err
	}
	if err = os.MkdirAll(dir, 0700); err != nil {
		return err
	}
	latest, err := latestVersion(dir)
	if err != nil {
		return err
	}
	if b.Version <= latest {
		return fmt.Errorf("version %d cannot replace version %d", b.Version, latest)
	}
	return signed.Write(filepath.Join(dir, fmt.Sprintf("%d.bundle", b.Version)), data)
}

func init() {
	rootCmd.AddCommand(&cobra.Command{Use: "keygen PREFIX", Short: "Create PREFIX.key and PREFIX.pub (Ed25519)", Args: cobra.ExactArgs(1), RunE: func(cmd *cobra.Command, args []string) error { return signed.Generate(args[0]) }})
	defs := &cobra.Command{Use: "definitions", Short: "Publish and install signed Builtin definitions"}
	rootCmd.AddCommand(defs)
	var key, trust string
	var version uint64
	var ttl time.Duration
	sign := &cobra.Command{Use: "sign RULES OUTPUT", Args: cobra.ExactArgs(2), Short: "Validate and sign a local signature array", RunE: func(cmd *cobra.Command, args []string) error {
		if version == 0 || ttl <= 0 || key == "" {
			return fmt.Errorf("provide --key, a positive --version and positive --ttl")
		}
		rules, err := signed.Read(args[0], 4<<20)
		if err != nil {
			return err
		}
		if _, err = builtin.ParseSignatures(rules); err != nil {
			return err
		}
		data, err := signed.Sign(key, signed.Definitions, bundle{version, time.Now().UTC().Add(ttl), rules})
		if err != nil {
			return err
		}
		return signed.Write(args[1], data)
	}}
	sign.Flags().StringVar(&key, "key", "", "Publisher signing key")
	sign.Flags().Uint64Var(&version, "version", 0, "Increasing version number")
	sign.Flags().DurationVar(&ttl, "ttl", 30*24*time.Hour, "Bundle lifetime")
	install := &cobra.Command{Use: "install FILE_OR_HTTPS_URL", Args: cobra.ExactArgs(1), Short: "Verify and install a newer bundle", RunE: func(cmd *cobra.Command, args []string) error {
		if trust == "" {
			return fmt.Errorf("--trust is required")
		}
		data, err := fetchBundle(cmd, args[0])
		if err != nil {
			return err
		}
		return installBundle(trust, data)
	}}
	install.Flags().StringVar(&trust, "trust", "", "Pinned publisher public key")
	defs.AddCommand(sign, install)
	scanCmd.Flags().StringVar(&definitionKey, "definitions-key", "", "Use installed signed definitions for this publisher key")
}

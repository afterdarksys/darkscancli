package main

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"os"

	"github.com/afterdarksys/darkscan/internal/signed"
	"github.com/afterdarksys/darkscan/pkg/scanner"
	"github.com/spf13/cobra"
)

const receiptLimit = 64 << 20

var receiptPath, signingKey string

type receipt struct {
	Version                                           string
	BinarySHA256                                      string
	DefinitionsSHA256                                 string
	DefinitionsVersion                                uint64
	Target                                            string
	Engines                                           []string
	Limits                                            scanner.Limits
	Recursive, Offline, IsolateNative, AutoQuarantine bool
	IncludeExtensions, ExcludeExtensions              []string
	FailOn                                            string
	Report                                            ScanReport
}

func binaryDigest() (string, error) {
	path, err := os.Executable()
	if err != nil {
		return "", err
	}
	f, err := os.Open(path)
	if err != nil {
		return "", err
	}
	defer f.Close()
	h := sha256.New()
	if _, err = io.Copy(h, f); err != nil {
		return "", err
	}
	return fmt.Sprintf("%x", h.Sum(nil)), nil
}

func readReceipt(path, trust string) (receipt, error) {
	var doc receipt
	if trust == "" {
		return doc, fmt.Errorf("a trusted receipt public key is required")
	}
	pub, err := signed.Public(trust)
	if err != nil {
		return doc, err
	}
	data, err := signed.Read(path, receiptLimit)
	if err != nil {
		return doc, err
	}
	if err = signed.Verify(pub, signed.Receipt, data, &doc); err != nil {
		return doc, err
	}
	return doc, nil
}

func writeReceipt(path, key string, doc receipt) error {
	data, err := signed.Sign(key, signed.Receipt, doc)
	if err != nil {
		return err
	}
	if len(data) > receiptLimit {
		return fmt.Errorf("signed receipt exceeds 64 MiB")
	}
	return signed.Write(path, data)
}

func init() {
	scanCmd.Flags().StringVar(&receiptPath, "attest", "", "Write a signed scan receipt to a new file")
	scanCmd.Flags().StringVar(&signingKey, "signing-key", "", "Ed25519 private key for --attest")
	var trust string
	verify := &cobra.Command{Use: "verify FILE", Args: cobra.ExactArgs(1), Short: "Verify and display a signed receipt", RunE: func(cmd *cobra.Command, args []string) error {
		doc, err := readReceipt(args[0], trust)
		if err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(doc)
	}}
	verify.Flags().StringVar(&trust, "trust", "", "Pinned receipt public key")
	group := &cobra.Command{Use: "receipt", Short: "Verify signed scan evidence"}
	group.AddCommand(verify)
	rootCmd.AddCommand(group)
}

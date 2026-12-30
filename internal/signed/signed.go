// Package signed authenticates versioned DarkScan JSON documents. The verifier
// always takes a trusted external public key, never one supplied by the document.
package signed

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"os"
	"path/filepath"
)

const Definitions = "darkscan.definitions.v1"
const Receipt = "darkscan.receipt.v1"

type envelope struct {
	Kind      string `json:"kind"`
	Payload   []byte `json:"payload"`
	Signature []byte `json:"signature"`
}

func Read(path string, max int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, max+1))
	if err != nil {
		return nil, err
	}
	if int64(len(b)) > max {
		return nil, fmt.Errorf("%s exceeds %d bytes", path, max)
	}
	return b, nil
}

// Publish a complete file without replacing an existing key, bundle or receipt.
func Write(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".darkscan-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err = f.Write(data); err == nil {
		err = f.Sync()
	}
	closeErr := f.Close()
	if err != nil {
		return err
	}
	if closeErr != nil {
		return closeErr
	}
	return os.Link(f.Name(), path)
}
func Generate(prefix string) error {
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return err
	}
	priv, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	public, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return err
	}
	if _, err = os.Lstat(prefix + ".pub"); !os.IsNotExist(err) {
		return fmt.Errorf("public key destination unavailable")
	}
	if err = Write(prefix+".key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: priv})); err != nil {
		return err
	}
	return Write(prefix+".pub", pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: public}))
}

func Public(path string) (ed25519.PublicKey, error) {
	b, err := Read(path, 8192)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM public key")
	}
	parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	pub, ok := parsed.(ed25519.PublicKey)
	if !ok {
		return nil, fmt.Errorf("expected Ed25519 public key")
	}
	return pub, nil
}
func Fingerprint(pub ed25519.PublicKey) string { return fmt.Sprintf("%x", sha256.Sum256(pub)) }
func Sign(path, kind string, value any) ([]byte, error) {
	b, err := Read(path, 8192)
	if err != nil {
		return nil, err
	}
	block, _ := pem.Decode(b)
	if block == nil {
		return nil, fmt.Errorf("invalid PEM signing key")
	}
	parsed, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return nil, err
	}
	priv, ok := parsed.(ed25519.PrivateKey)
	if !ok {
		return nil, fmt.Errorf("expected Ed25519 private key")
	}
	payload, err := json.Marshal(value)
	if err != nil {
		return nil, err
	}
	sig := ed25519.Sign(priv, append([]byte(kind+"\x00"), payload...))
	return json.Marshal(envelope{kind, payload, sig})
}
func Verify(pub ed25519.PublicKey, kind string, data []byte, dest any) error {
	var e envelope
	if err := json.Unmarshal(data, &e); err != nil {
		return err
	}
	if len(pub) != ed25519.PublicKeySize || e.Kind != kind || !ed25519.Verify(pub, append([]byte(kind+"\x00"), e.Payload...), e.Signature) {
		return fmt.Errorf("invalid %s signature", kind)
	}
	return json.Unmarshal(e.Payload, dest)
}

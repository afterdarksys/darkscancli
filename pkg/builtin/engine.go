// Package builtin provides a portable, read-only baseline without network or native libraries.
package builtin

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"regexp"
	"strings"

	"github.com/afterdarksys/darkscan/pkg/scanner"
)

type Signature struct {
	SHA256   string `json:"sha256"`
	Name     string `json:"name"`
	Severity string `json:"severity"`
}
type Engine struct{ signatures map[string]Signature }

func New() *Engine { return &Engine{signatures: map[string]Signature{}} }

// LoadSignatures reads a local JSON array, rejecting malformed or conflicting rules.
func LoadSignatures(path string) (*Engine, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, (4<<20)+1))
	if err != nil {
		return nil, err
	}
	if len(data) > 4<<20 {
		return nil, fmt.Errorf("signature file exceeds 4 MiB")
	}
	return ParseSignatures(data)
}

func ParseSignatures(data []byte) (*Engine, error) {
	if len(data) > 4<<20 {
		return nil, fmt.Errorf("signature file exceeds 4 MiB")
	}
	var entries []Signature
	dec := json.NewDecoder(bytes.NewReader(data))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&entries); err != nil {
		return nil, err
	}
	if entries == nil {
		return nil, fmt.Errorf("expected signature array")
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return nil, fmt.Errorf("trailing signature data")
	}
	e := New()
	for _, s := range entries {
		s.SHA256 = strings.ToLower(s.SHA256)
		b, err := hex.DecodeString(s.SHA256)
		if err != nil || len(b) != 32 || strings.TrimSpace(s.Name) == "" {
			return nil, fmt.Errorf("invalid hash signature")
		}
		if _, ok := e.signatures[s.SHA256]; ok {
			return nil, fmt.Errorf("duplicate hash signature")
		}
		s.Severity = strings.ToLower(s.Severity)
		switch s.Severity {
		case "low", "medium", "high", "critical":
		default:
			return nil, fmt.Errorf("invalid signature severity")
		}
		e.signatures[s.SHA256] = s
	}
	return e, nil
}

// Digest identifies the normalized local hash rules, independent of input order.
func (e *Engine) Digest() string {
	data, _ := json.Marshal(e.signatures)
	return fmt.Sprintf("%x", sha256.Sum256(data))
}

func (e *Engine) MatchHash(hash string) (Signature, bool) { s, ok := e.signatures[hash]; return s, ok }
func (e *Engine) Name() string                            { return "Builtin" }
func (e *Engine) Update(context.Context) error            { return nil }
func (e *Engine) Close() error                            { return nil }
func (e *Engine) Scan(ctx context.Context, path string) (*scanner.ScanResult, error) {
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
		return nil, fmt.Errorf("not a regular file")
	}
	return e.ScanReader(ctx, f, path)
}

type rule struct {
	name, severity, description string
	pattern                     *regexp.Regexp
	confirmed                   bool
}

var rules = []rule{
	{"Test.EICAR", "high", "EICAR antivirus test marker detected (test file, not live malware).", regexp.MustCompile(regexp.QuoteMeta(`X5O!P%@AP[4\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*`)), true},
	{"Secret.PrivateKey", "high", "Private key material found. Verify exposure and rotate if disclosed; content is redacted.", regexp.MustCompile(`-----BEGIN (RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----`), false},
	{"Secret.AWSAccessKey", "medium", "AWS access-key identifier found; verify whether it is active. Content is redacted.", regexp.MustCompile(`\b(AKIA|ASIA)[A-Z0-9]{16}\b`), false},
	{"Secret.GitHubToken", "high", "Potential GitHub token found. Verify exposure and rotate if disclosed; content is redacted.", regexp.MustCompile(`\bgh[pousr]_[A-Za-z0-9]{36,255}\b`), false},
	{"Script.DownloadAndExecute", "high", "Download piped into a shell; review the source and execution context.", regexp.MustCompile(`(?i)\b(curl|wget)\b[^\r\n]{0,1000}\|\s*(ba|z|k)?sh\b`), false},
	{"Script.EncodedPowerShell", "medium", "Encoded PowerShell command; inspect the decoded content before execution.", regexp.MustCompile(`(?i)\b(powershell|pwsh)(\.exe)?\b[^\r\n]{0,512}\s-(enc|encodedcommand)\s+[a-z0-9+/=]{16,}`), false},
	{"Script.PHPRequestExecution", "high", "PHP execution primitive consumes request input; review for a possible web shell.", regexp.MustCompile(`(?i)\b(eval|assert|system|shell_exec|passthru)\s*\(\s*\$_(GET|POST|REQUEST|COOKIE)\s*\[`), false},
}

func (e *Engine) ScanReader(ctx context.Context, r io.Reader, name string) (*scanner.ScanResult, error) {
	result := &scanner.ScanResult{FilePath: name, ScanEngine: e.Name()}
	h := sha256.New()
	seen := map[string]bool{}
	buf := make([]byte, 64<<10)
	var tail []byte
	var total int64
	for {
		if err := ctx.Err(); err != nil {
			return result, err
		}
		n, err := r.Read(buf)
		if n > 0 {
			total += int64(n)
			if total > scanner.DefaultLimits().MaxFileBytes {
				return result, fmt.Errorf("builtin input exceeds 100 MiB")
			}
			h.Write(buf[:n])
			block := append(tail, buf[:n]...)
			for _, rule := range rules {
				if !seen[rule.name] && rule.pattern.Match(block) {
					seen[rule.name] = true
					result.Infected = result.Infected || rule.confirmed
					result.Threats = append(result.Threats, scanner.Threat{Name: rule.name, Severity: rule.severity, Description: rule.description, Engine: e.Name()})
				}
			}
			start := len(block) - 4096
			if start < 0 {
				start = 0
			}
			tail = append([]byte(nil), block[start:]...)
		}
		if err == io.EOF {
			break
		}
		if err != nil {
			return result, err
		}
		if n == 0 {
			return result, io.ErrNoProgress
		}
	}
	result.SHA256 = hex.EncodeToString(h.Sum(nil))
	if sig, ok := e.signatures[result.SHA256]; ok {
		result.Infected = true
		result.Threats = append(result.Threats, scanner.Threat{Name: sig.Name, Severity: sig.Severity, Description: "Exact SHA-256 match in the supplied local signature set.", Engine: e.Name()})
	}
	return result, nil
}

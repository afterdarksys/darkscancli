# DarkScan

See [native workers, signed definitions and scan history](docs/TRUSTED_SCANS.md) for isolation, benchmarks, signed receipts, incremental scans and retrospective hash checks.

## Scan policy and definition updates

- Run `darkscan update` with a native ClamAV build and a configured `freshclam` executable. It uses FreshClam's configured sources and the writable `clamav.database_path`, then loads the database to verify it. Run `darkscan daemon update` to reload installed definitions in a running daemon. Scheduled mirror downloads remain separate.
- Explicit engine switches, profiles, rules paths, quarantine, progress, custom configuration and extension filters select local execution. If daemon fallback is disabled, pass `--standalone` to explicitly select local scanning. Plain daemon scans use the daemon's engine configuration.
- Directory scans honor `scan.include_extensions` and `scan.exclude_extensions` case-insensitively with optional leading dots. Exclusions win. For example, `{"scan":{"include_extensions":["pdf","docx"],"exclude_extensions":["docx"]}}` selects PDFs. Filters apply to the last suffix. Explicit files and members of selected archives are still inspected.
- CAPA capabilities and Viper notes are advisories. They can trigger `--fail-on` thresholds but cannot independently trigger automatic quarantine.

## Directory limits and coverage

```sh
darkscan scan --offline --clamav=false --max-directory-files 10000 --max-directory-bytes 1073741824 --output json ./downloads
```

The two flags override `scan.max_directory_files` and `scan.max_directory_bytes`. Zero means unlimited. Explicit limits select local execution. The daemon applies its own configuration to directory requests.

The scanner counts regular files after filtering toward the limits and uses sizes reported during traversal. A file that would exceed either limit stops the walk. Already queued work finishes, the report includes the error and the CLI exits 1. Explicit single files, archive contents and extended attributes remain subject to their separate per-file and expansion limits. These directory limits do not cap process memory, temporary disk space or actual bytes read if a file changes.

Text, JSON and XML report directory activity. In JSON, `directory.regular_files` counts regular files encountered, including filtered files and the first file over budget. `directory.submitted` counts files queued. `directory.walk_complete` describes traversal within the requested scope. A stopped walk cannot count unseen files. System directories skipped internally by the filesystem walker are outside these counts.

Check `Summary.incomplete` for operational failures, including engine and traversal errors. `Summary.completed_files` counts distinct report paths without recorded errors, including archive members and extended attributes. It does not measure detection accuracy. CSV retains its existing columns and records scan-wide failures in a `[scan]` row.

## Portable offline scanning and DarkAPI detection

Build without native antivirus libraries:

```sh
CGO_ENABLED=0 go build -o darkscan ./cmd/darkscan
./darkscan scan --offline --clamav=false ./downloads
./darkscan scan --offline --clamav=false --fail-on high --output json ./project
```

The default Builtin engine detects EICAR and optional local SHA-256 signatures, and reports advisory secret/script patterns with matched secret content redacted. Document and behavioral heuristics are advisory. Offline mode bypasses the daemon, cloud enrichment and S3/NFS access. Native ClamAV/YARA/Unicorn remain optional additions.

Check every scanned object's hash against DarkAPI (only SHA-256 is sent):

```sh
# Supply DARKAPI_API_KEY through your environment or secret manager.
./darkscan scan --cloud-hashes --cloud-max-requests 1000 --output json ./downloads
```

`--cloud-hashes` runs locally and uses DarkAPI's `is_malicious` verdict, bounded requests and an in-memory cache. API failures and exhausted budgets make the scan incomplete. Unknown hashes are not proof of safety. `--offline` and `--cloud-hashes` cannot be combined.

Use `--signatures ./signatures.json` with an array of objects containing `sha256` (64 hexadecimal characters), `name`, and `severity` (`low`, `medium`, `high`, or `critical`). The file is loaded locally; advisory matches do not trigger automatic quarantine. Exit codes are **0** for no policy-triggering findings, **2** for detections or the selected `--fail-on` threshold, and **1** for incomplete scans or operational failures.

Reports preserve per-engine evidence while counting unique report paths. Archive members and extended attributes are separate paths. Defaults bound each input to 100 MiB and each archive tree to 500 MiB expanded data, 10,000 members and five extraction levels. See [the review and capability limits](docs/SCANNER_REVIEW.md) for validation, compatibility changes and remaining work.


DarkScan is an open-source, multi-engine malware scanner written in Go. It integrates multiple detection engines to provide comprehensive malware analysis capabilities.

## Features

- **Multiple Detection Engines**
  - **ClamAV**: Industry-standard antivirus engine with extensive virus definitions
  - **YARA**: Pattern matching for malware research and detection
  - **CAPA**: Detect capabilities in executable files (FLARE team)
  - **Viper**: Malware analysis and management framework integration

- **Threat Intelligence Integrations**
  - **DarkAPI.io**: Access to threat intelligence feeds for malicious domains and IPs
    - Retrieve curated lists of malicious domains and IPs
    - Hash, domain and IP lookups plus indicator reputation (single and bulk)
    - Software supply-chain (typosquat) package checks and identity/breach exposure
    - Automatic threat-intel enrichment of infected scan results (hash lookup)
    - Driven from the CLI via `darkscan intel`, `darkscan package`, and `darkscan identity`
  - **filehashes.io**: File hash reputation and tracking
    - Submit and lookup file hashes (SHA256, SHA1, MD5)
    - Track hash sightings and reputation across the community

- **Flexible Scanning**
  - File and directory scanning
  - Recursive directory traversal
  - Context-aware scanning with cancellation support
  - Multiple concurrent engine execution

- **Library and CLI**
  - Use as a standalone CLI tool
  - Import as a Go library in your own projects
  - Clean, well-documented API

- **Configuration Management**
  - JSON-based configuration
  - Auto-creation of config on first run
  - Stored in `$HOME/.darkscan/config.json`

## Installation

### Prerequisites

1. **Go 1.25 or later**
   ```bash
   go version
   ```

2. **ClamAV** (optional but recommended)
   ```bash
   # macOS
   brew install clamav

   # Ubuntu/Debian
   sudo apt-get install clamav libclamav-dev

   # Fedora/RHEL
   sudo dnf install clamav clamav-devel
   ```

3. **YARA** (optional)
   ```bash
   # macOS
   brew install yara

   # Ubuntu/Debian
   sudo apt-get install libyara-dev

   # Fedora/RHEL
   sudo dnf install yara-devel
   ```

4. **CAPA** (optional)
   ```bash
   # Download from https://github.com/mandiant/capa/releases
   # Place in PATH or specify path in config
   ```

5. **Viper** (optional)
   ```bash
   # Install from https://github.com/viper-framework/viper
   pip install viper-framework
   ```

### Build from Source

```bash
git clone https://github.com/afterdarksys/darkscan.git
cd darkscan
go mod download
go build -o darkscan ./cmd/darkscan
```

### Install

```bash
go install github.com/afterdarksys/darkscan/cmd/darkscan@latest
```

## Quick Start

### Initialize Configuration

On first run, DarkScan will automatically create a configuration file at `$HOME/.darkscan/config.json`:

```bash
darkscan scan /path/to/file
```

Or explicitly initialize:

```bash
darkscan init
```

### Scan a File

```bash
darkscan scan /path/to/suspicious/file
```

### Scan a Directory

```bash
darkscan scan -r /path/to/directory
```

### Enable Specific Engines

```bash
# Scan with ClamAV and YARA
darkscan scan --clamav --yara --yara-rules=/path/to/rules /path/to/file

# Scan with all engines
darkscan scan --clamav --yara --capa --viper /path/to/file
```

## Configuration

The configuration file is located at `$HOME/.darkscan/config.json`:

Configuration files are created with owner-only (`0600`) permissions. Prefer
`DARKSCAN_DAEMON_TOKEN`, `DARKAPI_API_KEY`, and `FILEHASHES_API_KEY` environment
variables over storing credentials in the JSON file.

The daemon is local-only by default and requires both a bearer token and an
explicit scan boundary:

```bash
export DARKSCAN_DAEMON_TOKEN="$(openssl rand -hex 32)"
darkscand --scan-root /srv/darkscan-input
```

Enabling TCP additionally requires `--tls-cert` and `--tls-key`. Remote daemon
clients must use HTTPS; plaintext HTTP is accepted only for loopback addresses.

```json
{
  "clamav": {
    "enabled": true,
    "database_path": "/var/lib/clamav",
    "auto_update": false
  },
  "yara": {
    "enabled": false,
    "rules_path": ""
  },
  "capa": {
    "enabled": false,
    "exe_path": "capa",
    "rules_path": ""
  },
  "viper": {
    "enabled": false,
    "exe_path": "viper-cli",
    "project_name": "default"
  },
  "darkapi": {
    "enabled": false,
    "api_key": "",
    "base_url": "https://api.darkapi.io",
    "features": {
      "bad_domains": true,
      "bad_ips": true,
      "domain_lookup": true,
      "ip_lookup": true,
      "bulk_lookup": true
    }
  },
  "filehashes": {
    "enabled": false,
    "api_key": "",
    "base_url": "https://api.filehashes.io",
    "submit_hash": true,
    "lookup_hash": true
  },
  "scan": {
    "recursive": true,
    "max_file_size": 104857600,
    "exclude_extensions": [],
    "include_extensions": [],
    "threads": 4
  }
}
```

### Configuration Options

#### ClamAV
- `enabled`: Enable/disable ClamAV engine
- `database_path`: Path to ClamAV virus definition database
- `auto_update`: Automatically update definitions (not yet implemented)

#### YARA
- `enabled`: Enable/disable YARA engine
- `rules_path`: Path to YARA rules file or directory

#### CAPA
- `enabled`: Enable/disable CAPA engine
- `exe_path`: Path to CAPA executable
- `rules_path`: Path to CAPA rules (optional)

#### Viper
- `enabled`: Enable/disable Viper engine
- `exe_path`: Path to viper-cli executable
- `project_name`: Viper project name to use

#### DarkAPI
- `enabled`: Enable/disable DarkAPI.io integration
- `api_key`: Your DarkAPI.io API key
- `base_url`: DarkAPI.io base URL (default: https://api.darkapi.io)
- `features`: Configure which DarkAPI features to use
  - `bad_domains`: Retrieve and check against malicious domain lists
  - `bad_ips`: Retrieve and check against malicious IP lists
  - `domain_lookup`: Enable individual domain threat lookups
  - `ip_lookup`: Enable individual IP threat lookups
  - `bulk_lookup`: Enable bulk threat lookups for multiple indicators
  - `reputation`: Enable indicator reputation lookups (`darkscan intel reputation`)
  - `packages`: Enable software supply-chain package checks (`darkscan package check`)
  - `identity_exposure`: Enable breach/PII exposure lookups (`darkscan identity exposure`)
  - `hash_lookup`: Enable hash lookups and automatic enrichment of infected scan results

### Threat Intelligence Commands

Once `darkapi` is enabled and an `api_key` is set in `~/.darkscan/config.json`, the
following commands query DarkAPI.io. All honor the global `--output text|json` flag.

```bash
# Indicator lookups
darkscan intel hash <sha256|md5>
darkscan intel domain evil.example.com
darkscan intel ip 203.0.113.7

# Threat feeds
darkscan intel feeds                 # list available feeds
darkscan intel feeds bad-domains     # fetch one feed

# Reputation (single or bulk from a file, one indicator per line)
darkscan intel reputation 203.0.113.7
darkscan intel reputation --bulk indicators.txt

# Software supply-chain checks
darkscan package check npm/lodash@4.17.21
darkscan package check --file package.json       # or requirements.txt

# Identity / breach exposure
darkscan identity exposure user@example.com
```

When `darkapi.enabled` and `features.hash_lookup` are set, `darkscan scan` automatically
looks up the SHA-256 of any **infected** file and attaches the result to the scan output
under `threat_intel`. Enrichment is best-effort and never fails a scan.

#### FileHashes
- `enabled`: Enable/disable filehashes.io integration
- `api_key`: Your filehashes.io API key
- `base_url`: filehashes.io base URL (default: https://api.filehashes.io)
- `submit_hash`: Submit file hashes to the filehashes.io database
- `lookup_hash`: Query filehashes.io for hash reputation and statistics

#### Scan
- `recursive`: Scan directories recursively
- `max_file_size`: Maximum file size to scan (bytes)
- `exclude_extensions`: File extensions to exclude
- `include_extensions`: File extensions to include (empty = all)
- `threads`: Number of concurrent scanning threads

## Using as a Library

```go
package main

import (
    "context"
    "fmt"
    "log"

    "github.com/afterdarksys/darkscan/pkg/scanner"
    "github.com/afterdarksys/darkscan/pkg/clamav"
    "github.com/afterdarksys/darkscan/pkg/yara"
)

func main() {
    // Create scanner
    s := scanner.New()

    // Register ClamAV engine
    clamavEngine, err := clamav.New("/var/lib/clamav")
    if err != nil {
        log.Fatal(err)
    }
    defer clamavEngine.Close()
    s.RegisterEngine(clamavEngine)

    // Register YARA engine
    yaraEngine, err := yara.New("/path/to/rules")
    if err != nil {
        log.Fatal(err)
    }
    defer yaraEngine.Close()
    s.RegisterEngine(yaraEngine)

    // Scan a file
    ctx := context.Background()
    results, err := s.ScanFile(ctx, "/path/to/file")
    if err != nil {
        log.Fatal(err)
    }

    // Process results
    for _, result := range results {
        if result.Infected {
            fmt.Printf("Threat detected by %s:\n", result.ScanEngine)
            for _, threat := range result.Threats {
                fmt.Printf("  - %s: %s\n", threat.Name, threat.Description)
            }
        }
    }
}
```

## CLI Usage

### Commands

#### `scan`
Scan a file or directory for malware.

```bash
darkscan scan [flags] <path>
```

**Flags:**
- `-r, --recursive`: Scan directories recursively (default: true)
- `--clamav`: Enable ClamAV engine (default: true)
- `--yara`: Enable YARA engine
- `--capa`: Enable CAPA engine
- `--viper`: Enable Viper engine
- `--yara-rules <path>`: Path to YARA rules
- `--capa-rules <path>`: Path to CAPA rules

#### `init`
Initialize configuration file.

```bash
darkscan init
```

#### `update`
Update scan engine definitions.

```bash
darkscan update
```

#### `version`
Show version information.

```bash
darkscan version
```

### Global Flags

- `-c, --config <path>`: Config file path (default: `$HOME/.darkscan/config.json`)
- `-o, --output <format>`: Output format (text, json)
- `-v, --verbose`: Verbose output

## Directory Structure

```
$HOME/.darkscan/
├── config.json          # Configuration file
├── yara-rules/          # YARA rules directory
├── capa-rules/          # CAPA rules directory
└── logs/                # Scan logs
```

## Engine Details

### ClamAV
ClamAV integration uses CGO to wrap `libclamav`. It provides:
- Signature-based malware detection
- Real-time database updates via `freshclam`
- Extensive virus definition database

**Database Location:**
- Linux: `/var/lib/clamav`
- macOS (Homebrew): `/usr/local/share/clamav`

**Update Definitions:**
```bash
sudo freshclam
```

### YARA
YARA integration uses `go-yara` for pattern matching:
- Custom rule support
- File and directory rule loading
- Detailed match information

**Example YARA Rule:**
```yara
rule SuspiciousPE {
    meta:
        description = "Detects suspicious PE files"
    strings:
        $mz = "MZ"
        $suspicious = "malicious_function"
    condition:
        $mz at 0 and $suspicious
}
```

### CAPA
CAPA detects capabilities in executable files:
- ATT&CK technique mapping
- Malware Behavior Catalog (MBC) mapping
- Detailed capability reports

**Download Rules:**
```bash
git clone https://github.com/mandiant/capa-rules.git ~/.darkscan/capa-rules
```

### Viper
Viper framework integration for malware management:
- Hash-based sample identification
- Project-based organization
- Tag and note support

## Development

### Project Structure

```
.
├── cmd/
│   └── darkscan/        # CLI application
│       └── main.go
├── pkg/
│   ├── scanner/         # Core scanner logic
│   ├── clamav/          # ClamAV engine
│   ├── yara/            # YARA engine
│   ├── capa/            # CAPA engine
│   ├── viper/           # Viper engine
│   └── config/          # Configuration management
├── internal/
│   └── utils/           # Internal utilities
├── go.mod
├── go.sum
└── README.md
```

### Running Tests

```bash
go test ./...
```

### Building

```bash
# Build for current platform
go build -o darkscan ./cmd/darkscan

# Cross-compile
GOOS=linux GOARCH=amd64 go build -o darkscan-linux ./cmd/darkscan
GOOS=windows GOARCH=amd64 go build -o darkscan.exe ./cmd/darkscan
```

## Contributing

Contributions are welcome! Please:

1. Fork the repository
2. Create a feature branch
3. Make your changes
4. Add tests
5. Submit a pull request

## License

This project is licensed under the MIT License. See LICENSE file for details.

## Acknowledgments

- **ClamAV**: Cisco Talos
- **YARA**: Victor M. Alvarez
- **CAPA**: Mandiant FLARE team
- **Viper**: Viper Framework developers

## Security Notice

This tool is designed for legitimate security research, malware analysis, and system protection. Users are responsible for ensuring they have appropriate authorization before scanning files and systems.

## Support

- Issues: https://github.com/afterdarksys/darkscan/issues
- Documentation: https://github.com/afterdarksys/darkscan/wiki

## Roadmap

- [ ] Automated ClamAV definition updates
- [ ] JSON output format
- [ ] Scan result logging
- [ ] Quarantine functionality
- [ ] REST API server mode
- [ ] Docker container support
- [ ] Additional engine integrations
- [ ] Performance optimizations
- [ ] Enhanced reporting

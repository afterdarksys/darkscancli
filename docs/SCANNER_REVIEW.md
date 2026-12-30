# Scanner review and overhaul

This change establishes a portable offline baseline, integrates DarkAPI hash verdicts into detection, and hardens scan completion semantics. It is not evidence of comprehensive malware detection or a completed audit of every parser.

## Fixed findings

| Priority | Finding | Resolution |
|---|---|---|
| High | File engine errors were discarded; directory walk errors disappeared; some scans could report success with no engines. | Preserve engine failures in results, propagate traversal/cancellation errors, reject scans without engines. JSON errors survive daemon serialization. |
| High | Canceling workers could strand a producer in `Submit`, leaving directory scans hung. | Context-aware submission, immutable configuration snapshots, no scanner lock held while invoking engines/middleware. |
| High | Archives silently truncated large members, lacked aggregate expansion/depth limits, skipped container scanning, and missed nested memory streams. | Scan containers and children, recognize ZIP/TAR/GZIP by content, spool members to private temporary files, bound actual expanded bytes, entries and depth, report limits and clean up partial extraction. |
| High | Remote VFS `Name()` was assumed to identify a usable local file. | Only actual `*os.File` handles use the local fast path; other streams use bounded spooling. |
| High | Forensic identity hashes covered only the analysis prefix of large files. | Stream the remainder into all identity hashes while keeping sampled analysis bounded. |
| High | Redirects could forward DarkAPI keys or daemon bearer tokens to another endpoint. | Disable redirects for authenticated requests and health checks; redact reflected API keys; validate successful JSON and typed hash responses. |
| High | Same-second quarantine operations on identical files reused a directory; restore copies could overwrite an existing target. | Random entry IDs, exclusive directory/file creation, copied-hash verification and source identity check before removal. |
| Medium | Document keyword matches and heuristic scores set `Infected`, enabling automatic quarantine without confirmed malware evidence. | Report these as advisory findings; exact local signatures, EICAR, native signatures and malicious API hash verdicts retain detection behavior. |
| Medium | Hash integration enriched only local positives. | Explicit `--cloud-hashes` engine checks every scanned object using the local backend's `is_malicious` response contract. |
| Medium | Reports counted engines as files; history could overwrite a detection with a later clean engine result; export errors did not affect exit status. | Aggregate by report path, separate advisories/incomplete scans, combine history/quarantine verdicts, propagate export errors, define exit codes. |
| Medium | Unix daemon discovery probed TCP localhost; default portable scans registered unavailable Unicorn; libpcap broke no-CGO builds. | Health checks use the Unix transport, expose sandbox availability, and provide an explicit unavailable capture implementation. |
| Medium | First-run config ignored environment secrets; partial configs lost defaults. | Apply defaults before decoding and environment overrides after loading/creating configuration. Environment secrets are not written during first-run creation. |
| Medium | CSV output accepted spreadsheet formula prefixes. | Escape formula-leading cells and return buffered CSV write failures. |

## New offline capability

`Builtin` is enabled in the CLI, daemon and native library initializer. It streams files, computes SHA-256, detects the EICAR test marker and exact signatures from a user-supplied JSON file. Advisory rules identify private-key headers, AWS access-key IDs, common GitHub token forms, download-to-shell scripts, encoded PowerShell commands and PHP request-to-execution patterns. Rule matches are deduplicated and do not include captured secret values. These are bounded pattern checks, not secret-validity checks or a complete malware classifier.

`--offline` bypasses daemon discovery, DarkAPI/FileHashes configuration and remote S3/NFS targets. It does not implement an operating-system network sandbox around separately installed tools. Existing independently invoked network commands remain online commands.

## DarkAPI contract

Verified against the local `~/development/darkapi.io/api/app.py` `lookup_hash` route and `api/free_tier_routes.py` `hash_lookup` route. Both use `GET /v1/hash/<sha256>` and `is_malicious`. The scanner rejects missing verdicts and mismatched returned hashes. Only SHA-256 is sent: file bytes, filenames, secret findings and paths are not uploaded by this engine.

Cloud lookups use a 30-second HTTP timeout, serialized requests, a five-minute in-memory cache capped at 4096 entries, and a configurable per-scan request budget (default 1000). Errors are not cached. Budget exhaustion and API failures appear as incomplete coverage, not a clean verdict. Requests are not automatically retried, avoiding hidden credit consumption. `false` means no known malicious match, not proof of safety. Existing opt-in enrichment remains available separately.

## Limits and compatibility

- Default scanner limits: 100 MiB per input, 500 MiB expanded bytes and 10,000 members per top-level archive tree, five extraction levels, four workers. GZIP consumes one level; a gzipped TAR consumes another. The CLI honors configured file size and worker count; `scanner.SetLimits` exposes all limits to embedders.
- Builtin and DarkAPI engine reader methods independently cap input at 100 MiB. Raising the outer scanner limit above that does not raise their independent limit; their failures remain visible.
- Archive extraction now always spools to disk; legacy `InMemory`/`MaxMemoryMB` fields remain for source compatibility but no longer request memory extraction.
- Archive members and extended attributes are separate report paths. Summary counts are unique report paths, including those virtual objects, rather than only physical filesystem entries.
- Walks omit symlinks and special files. Direct local scans reject them. `LocalFS.Stat` now uses `Lstat`.
- `Infected` retains its public name for compatibility, but advisory findings no longer set it. Default detections exit 2; advisory thresholds are selected with `--fail-on`. Incomplete scans/export failures exit 1 and take precedence over findings.
- Pure-Go builds support scanning and JSON/CSV/XML reports. SQLite history, packet capture and native ClamAV/YARA/Unicorn still need appropriate native builds. Quarantine itself does not require SQLite.
- Quarantine supports physical local files; virtual archive-member paths are not extracted into automatic deletion targets. Such quarantine failures are returned explicitly.

## Validation

Portable full-package tests and `go vet ./...` passed on the local macOS environment. Race-detector tests passed for scanner, archive, builtin, DarkAPI, configuration, forensics and worker packages. The portable CLI was built and exercised with clean files, EICAR, advisory threshold behavior, redaction, nested ZIP, GZIP, local hash signatures, missing targets and explicitly unavailable engines. DarkAPI integration tests use local HTTP fixtures; no production API calls or sample uploads were made. Native engine end-to-end behavior was not validated in this environment. CI now includes Linux and macOS portable jobs alongside the existing native job.

## Follow-up work before a world-class claim

1. Establish versioned benign and malicious evaluation corpora, measured recall/false-positive targets, parser fuzzing, adversarial resource tests, and reproducible performance benchmarks. EICAR verifies the detection path only.
2. Isolate native parsers and emulation in restricted worker processes with wall-clock/memory limits; context checks cannot interrupt a blocked third-party/native engine or arbitrary blocked reader.
3. Add signed, versioned signature distribution, provenance, rollback protection and reproducible releases. Supplied local signatures are trusted user input; they are not vendor-authenticated.
4. Stream results and expose whole-scan disk/result-memory budgets. Current archive budgets apply per top-level file, and archive metadata parsing itself is not a hard process memory sandbox. Directory-wide result accumulation and native parser allocations still require profiling and tighter controls.
5. Add richer structured document decoding (including compressed VBA/PDF content), supported-coverage indicators, consistent filter/profile semantics and corpus-tested rules. Directory traversal now applies extension filters and optional input file and byte limits.
6. Add SARIF, policy profiles, SBOM/dependency inventory, signed baseline drift checks and contract fixtures for additional DarkAPI services. These are separate features, not silently claimed by this change.
7. Audit the remaining daemon endpoints, VFS implementations, restore provenance, concurrent file replacement during scanning/quarantine, and cross-platform native engines. Path-based scanning still has filesystem race exposure against an actively modifying adversary; the added quarantine checks do not make removal atomic with validation.

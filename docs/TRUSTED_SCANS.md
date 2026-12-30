# Native workers, signed definitions and scan history

## Isolate native scans

Use a native build with the relevant dependencies installed. For example, to use YARA without ClamAV, run

```sh
darkscan scan --offline --isolate-native --clamav=false --yara --yara-rules ./rules ./downloads
```

The CLI and daemon read these settings from the `scan` section of the configuration file.

```json
{
  "scan": {
    "isolate_native": true,
    "native_timeout_seconds": 120,
    "native_memory_mib": 0,
    "threads": 2
  }
}
```

Each ClamAV, YARA and Unicorn initialization or scan gets a fresh process with a minimal environment, a 1 MiB reply limit and a wall-clock deadline. Zero seconds selects 120 seconds. A crash, timeout or invalid response fails the operation. Per-file database loading can be expensive. The worker uses the caller's OS identity and filesystem access. It provides crash containment only. Network and filesystem sandboxing require separate OS controls. Other engines, archive extraction, the C bridge and manual definition updates are outside this mode.

Linux supports an optional per-worker virtual address space limit in MiB. Zero disables it. Leave room for Go's virtual memory reservations and engine databases. Other platforms reject nonzero limits during worker initialization. Isolation is off by default.

## Publish and install definitions

Generate separate key pairs in private directories outside the scan tree. Keep the publisher's private key on the publishing machine. Transfer public keys to verifiers through an independently trusted channel.

```sh
darkscan keygen publisher
darkscan definitions sign rules.json rules.bundle --key publisher.key --version 1 --ttl 720h
darkscan definitions install rules.bundle --trust publisher.pub
darkscan scan --offline --clamav=false --definitions-key publisher.pub ./downloads
```

Use the Builtin SHA-256 JSON array described in the README. The install command also accepts an HTTPS URL without embedded credentials or redirects. A signed bundle contains the rules, a positive increasing version and an expiration time. Installation and loading both verify the Ed25519 signature and expiration. The CLI stores bundles under `~/.darkscan/definitions/<public-key-fingerprint>/` and reads the highest installed version. An invalid or expired latest version fails closed. Publish a higher version to recover. Keep the directory protected and the clock accurate. Deleting local state removes the rollback history. A new publisher key has a separate version history.

This workflow covers Builtin rules. ClamAV continues to use FreshClam. Plain `--signatures` still accepts locally trusted unsigned rules. Signed rules, receipts and incremental mode use local execution. Private keys are unencrypted PKCS#8 PEM files. Generated artifacts use exclusive creation via a temporary file and hard link on the same filesystem. Pick new output paths on a filesystem supporting hard links.

## Sign, verify and reuse a scan

```sh
darkscan keygen analyst
darkscan scan --offline --clamav=false --attest first.receipt --signing-key analyst.key ./downloads
darkscan receipt verify first.receipt --trust analyst.pub
darkscan scan --offline --clamav=false --incremental first.receipt --receipt-key analyst.pub \
  --attest second.receipt --signing-key analyst.key ./downloads
```

Receipts contain the report, target, scan time, scanner version and executable SHA-256, active engine names, Builtin definition digest and bundle version, limits, filters and selected policy settings. Receipts can contain sensitive paths and findings. They are signed, readable evidence. They do not prove the host was uncompromised or record the full native rule databases. Verification authenticates the signed document, including incomplete reports. Check `Report.Summary.incomplete` and the original scan exit code. The signed file limit is 64 MiB. Receipt and report paths must be distinct. Use a fresh report file when using signed workflows.

Incremental mode verifies the receipt, rejects incomplete scans and hashes each current input. Only clean Builtin results without advisories qualify for reuse. Changing the executable or normalized Builtin definitions triggers a full Builtin pass. Other engines and archive processing still run. JSON reports include `Summary.reused_builtin` and a `reused` flag on reused results. Signing keys trusted for reuse should belong to trusted scanners only.

## Recheck historical hashes

Use one source at a time. The first command stays offline. The second explicitly sends unique SHA-256 hashes to the configured DarkAPI endpoint using the configured API key.

```sh
darkscan retrospect first.receipt --receipt-key analyst.pub --definitions-key publisher.pub
darkscan retrospect first.receipt --receipt-key analyst.pub --cloud-hashes --cloud-max-requests 500
```

The command verifies a complete receipt and checks previously uninfected Builtin hashes, including advisories. It reports matching historical paths in JSON even if the originals have been removed. It does not inspect current files or quarantine anything. A match describes a current hash verdict and may already have been detected by a different engine. If the number of distinct eligible hashes exceeds the cloud budget, no request is sent. Exit codes are 0 for no matches, 2 for matches and 1 for operational failure.

## Repeat the evaluation

```sh
CGO_ENABLED=0 go test ./pkg/builtin -count=1 -run TestEvaluation -v -bench BenchmarkBuiltin -benchmem
sh tests/receipts.sh
```

The checked-in corpus has six clean controls, two advisory controls and two EICAR variants. The test measures three-way classification and binary detection counts, recall and false-positive rate. The benchmark measures in-memory scanning on repetitive 4 KiB and 1 MiB inputs. These are regression checks. Real-world effectiveness requires independently labeled, representative samples.

To evaluate another local JSON corpus, set `DARKSCAN_EVALUATION` to its absolute path. Follow [the fixture schema](../pkg/builtin/testdata/evaluation.json) and include both positive and negative controls. Optionally set `DARKSCAN_EVALUATION_RULES` to a local signature array. Any verdict mismatch fails the test. The workflow test uses temporary keys, a synthetic rule and a disposable home directory.

# CryptoBOM-Guard Risk Register

This register records risks surfaced by the current scanner and the limits of
the `cryptobom-risk-v1` score and `cryptobom-status-v1` quantum status. It is
intended to guide CBOM/dashboard integration and review; it is not a compliance
attestation.

## Current register

| ID | Risk | Status / evidence | Handling |
| --- | --- | --- | --- |
| RR-01 | RSA, ECC, DH, and similar classical public-key assets are vulnerable to future quantum attacks. | Scanner findings marked `shor-vulnerable` receive `quantum_status: vulnerable`. | Surface the finding and score for migration planning. Preserve algorithm and reported key size when present. |
| RR-02 | Known broken primitives may be used in source or binary assets. | Explicit `broken` category or DES, 3DES, RC4, MD5, and SHA-1 patterns receive `quantum_status: broken`. | Treat these as present-day weaknesses and prioritize remediation. |
| RR-03 | Some findings do not provide enough evidence to establish quantum safety or vulnerability. | Generic imports, unclassified algorithms, and missing public-key size context remain `unknown`. The current 47 sample findings include 20 `unknown`. | Display `unknown` without converting it to `safe`; use source evidence and scanner metadata for follow-up. |
| RR-04 | A `safe` label could overstate assurance when algorithm, configuration, or evidence is incomplete. | No current AST sample finding has sufficient explicit PQC evidence; the 47 sample findings include zero `safe`. | Assign `safe` only to a recognized ML-KEM, ML-DSA, or SLH-DSA finding explicitly categorized as PQC/post-quantum/quantum-safe and rated low or informational. |
| RR-05 | Symmetric algorithms can be affected by Grover's algorithm, but key size and mode determine whether the evidence supports a vulnerable label. | A Grover-impacted finding is marked `vulnerable` when a reported key size is below 256 bits. Missing size or mode/context remains `unknown` unless the scanner explicitly flags a weak configuration. | Keep the quantum exposure score separate from the status label; do not infer safety from a 256-bit size alone. |
| RR-06 | TLS cipher-suite names do not always reveal the negotiated key exchange, especially for TLS 1.3. | The TLS scanner emits `key_exchange` only for suites that expose it and emits certificate `public_key_algorithm` and `key_size` when it inspects certificates. | Treat missing exchange or certificate evidence as incomplete; do not infer a safe TLS status from cipher-suite strength alone. |
| RR-07 | Binary signature findings may omit key-size data. | Binary public-key findings are still classified by their identified algorithm and receive `key_size_status: not-reported` when size is absent. | Preserve missing key-size information and avoid inventing values. Use `confidence`, signature, and evidence fields as supplied by the scanner. |

## Method and metadata

- Risk scores remain 0–100 under `cryptobom-risk-v1` with formula marker
  `cryptobom-risk-v2` (sensitivity, retention, exact token matching, mixed-TLS
  authentication checks, distinct `AES-128` vs `AES-256` Grover exposure
  margins, invalid key-size rejection, and per-service aggregation).
- The separate `quantum_status` field uses `safe`, `vulnerable`, `broken`, or
  `unknown`, identified by `risk_scoring.quantum_status_methodology` set to
  `cryptobom-status-v1`.
- `unknown` is the default when evidence does not meet the documented criteria.
- Binary findings can be passed as a JSON array or report object to
  `scanner-python/risk_scoring.py`; TLS and AST reports use the same scorer.
  UTF-8 BOM JSON inputs are supported.

## Scanner Security Hardening Register (`fix/final-scanner-hardening`)

| Risk ID | Description | Likelihood | Impact | Score | Mitigation | Owner | Status |
| --- | --- | --- | --- | --- | --- | --- | --- |
| SR-01 | Silent skipping of unreadable or invalid UTF-8 files | Medium | High | High | `ts_scanner.scan_path_with_stats()` warns to stderr, records `skipped_files`, marks `scan_status: "incomplete"`, and exits `2` by default (`--allow-incomplete` opt-out). | Member 1 | Mitigated & locally tested |
| SR-02 | Unbounded file/directory reads and traversal exhaustion | Medium | Medium | Medium | Incremental `os.walk` with `DEFAULT_MAX_FILE_BYTES` (2 MiB), `DEFAULT_MAX_TOTAL_BYTES` (128 MiB, counting failed/growing reads), `DEFAULT_MAX_VISITED_ENTRIES` (50,000), `DEFAULT_MAX_SOURCE_FILES` (10,000), and `DEFAULT_MAX_DEPTH` (64). | Member 1 | Mitigated & locally tested |
| SR-03 | Symlink/junction traversal & non-atomic Windows TOCTOU | Low | High | Medium | `followlinks=False`, `onerror` handler, `_is_reparse_point()`, canonical containment, `lstat`/`fstat` `S_ISREG` + inode/dev identity check, and `O_NOFOLLOW`/`O_NONBLOCK` where supported. Windows Python lacks kernel-atomic `O_NOFOLLOW`; symlink/junction tests are mocked on unprivileged Windows. | Member 1 | Partially mitigated (platform limits open) |
| SR-04 | Silent partial/empty results on syntax errors or policy-gate fallback | Medium | High | High | `scan_source_with_meta()` reports `tree.root_node.has_error`; `policy_gate.py` removes the fallback, fails closed on missing `scan_source_with_meta()`, syntax errors, invalid UTF-8/oversized supported source files, and incomplete external `--ast-findings`. | Member 1 / Member 2 | Mitigated & locally tested |
| SR-05 | Implausible or fractional key sizes accepted | Low | Medium | Low | Integer-only positive key-size check plus algorithm-aware bounds (`AES`: 128/192/256; `3DES`: 112/128/168/192; `DES`: `<= 64`; `RSA`/`DSA`/`DH`: `<= 16384`; `ECC`: `<= 1024`; PQC excluded from classical bounds; general cap `<= 65536`). Invalid metadata cannot produce `safe`. | Member 1 | Mitigated & locally tested |
| SR-06 | Python Tree-sitter AST deviation from original Rust AST spec | High | Medium | Medium | Disclosed across README, acceptance checklist, and scanner docs; no Rust rewrite performed in this hardening phase. | Team | Open (pending evaluator acceptance) |
| SR-07 | Cross-file / inter-procedural dataflow & non-AST configs | Medium | Medium | Medium | Single-file local AST analysis only; `nginx`/`apache` configs remain outside AST scope. | Team | Open limitation |

See [scanner-python/README.md](../scanner-python/README.md) for the full scoring
and status classification rules.

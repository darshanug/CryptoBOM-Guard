# Member 4: Ownership, Native Dependencies, Readiness & Remediation Lifecycle

## 1. Explicit Ownership Mapping (`cbom/ownership.py`)

Supply an explicit JSON mapping file to `cbom_engine.py`:

```powershell
python cbom/cbom_engine.py <inputs...> --ownership-map ownership-map.json
```

Schema:

```json
{
  "source_prefixes": {
    "python_service": {
      "service": "python-service",
      "repository": "owner/repo",
      "owner": "team-name"
    }
  },
  "tls_endpoints": {
    "127.0.0.1:8448": {
      "service": "nginx",
      "owner": "platform-team"
    }
  }
}
```

Guarantees:
- Preserves scanner-supplied ownership (`ownership_source: "scanner"`).
- Strict path-segment boundaries (`python_service` never matches `python_service_v2`).
- Requires explicit `host:port` for TLS endpoints (bare hostnames rejected).
- Rejects conflicting mappings against scanner-supplied values.
- Unmapped assets remain `ownership_source: "unknown"`; nothing is invented.

## 2. Native CycloneDX 1.6 Dependencies (`cbom/dependencies.py`)

`cbom_engine.py` generates `type: "application"` and `type: "library"` components and top-level `dependencies[]` solely from explicit asset metadata and native CycloneDX references (`cryptoRefArray`, `signatureAlgorithmRef`, `subjectPublicKeyRef`, `algorithmRef`).

Identifiers use deterministic, collision-resistant `<prefix>:<readable>-<sha256-10>` `bom-ref` values so distinct repositories, services, and libraries (including slug collisions like `org/a-b` vs `org-a/b`) never merge.

The dashboard (`useCBOM.js` -> `App.jsx` -> `DependencyGraph.jsx` -> `buildGraph(assets, nativeCbom)`) consumes native dependencies directly (`origin: "native"`) without counting `application` or `library` components as cryptographic assets, while keeping legacy fallback (`origin: "inferred"`) for older CBOMs.

## 3. Quantum Readiness Score & Controlled Demo

- Readiness = `quantum-safe assets / total cryptographic assets` (`application`/`library` nodes excluded).
- Returns `N/A` when `scan_status` is `incomplete` or any asset lacks a safety classification (`unknown`).
- Controlled 3-asset demonstration (`hashlib.md5`, `RSA.generate(1024)`, `oqs.KeyEncapsulation("ML-KEM-768")`): `total=3` (`broken: 1`, `vulnerable: 1`, `safe: 1`), `scan_status=complete`, **`readiness=33.3%`** (`1/3`). This minimal demo is **not** the full project inventory.

## 4. Remediation Lifecycle Evidence Contract (`dashboard/src/utils/remediationLifecycle.js`)

Supported states: `detected` -> `recommendation_generated` -> `pr_opened` -> `fix_applied` -> `rescan_verified`.

- Loaded from `cbom.metadata.properties` entries named `cryptobom-guard:remediation_lifecycle`.
- Recommendations and PR URLs alone **never** count as applied or verified fixes.
- `fix_applied` requires non-empty `target` and `fix_evidence`.
- `rescan_verified` requires `target`, `fix_evidence`, `rescan_id`, `rescan_status === "complete"`, `rescan_confirmed_absent === true`, and non-empty `evidence` summary.
- Missing findings from an `incomplete` scan never count as verified.
- Completed verified history is preserved against a stable baseline even after a finding disappears from the current CBOM.
- **Limitation:** No cryptographic signature verification is performed on lifecycle evidence records; real verified remediation progress remains pending until genuine post-fix complete rescan evidence is supplied.

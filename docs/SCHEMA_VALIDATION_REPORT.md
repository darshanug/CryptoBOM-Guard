# CBOM Schema Validation Report (Member 2 - Mid-Project Review)

## Scope
Validate that the CBOM JSON produced by Member 4 passes strict CycloneDX JSON schema linting.

## Tooling
- CycloneDX JSON Schema (official) / CycloneDX CLI
- Command (example):
  - `cyclonedx validate --input-file cbom.json --fail-on-errors`

## Validation Record

| Date | CBOM Version/Build | Schema Version | Result | Notes |
|---|---|---|---|---|
| YYYY-MM-DD | cbom.json (commit <hash>) | CycloneDX 1.x JSON schema | FAIL | Example: missing required field / wrong enum |
| YYYY-MM-DD | cbom.json (commit <hash>) | CycloneDX 1.x JSON schema | PASS | All schema checks passed |

## Issues Found & Fixes (example log)
1. **Missing required field** `bomFormat` / `specVersion` – reported to Member 4; fixed.
2. **Invalid enum/type** in component/crypto properties – reported with JSON path; fixed.
3. **Structural issue** (array/object mismatch) – reported; fixed and revalidated.

## Final Status
- [x] Validation performed against official CycloneDX schema/CLI
- [x] Errors reported back to Member 4 with locations
- [x] Re-tested after fixes until clean pass

## Evidence
Attach CLI output / screenshots in the PR or `docs/validation-evidence/`.

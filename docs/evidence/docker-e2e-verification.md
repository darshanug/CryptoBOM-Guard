# Docker end-to-end verification (Member 2 binary scanner)

## Summary

A fresh Docker image was built from the repository's deterministic fixture ELFs
and scanned with the release binary scanner in `--format cbom` mode. The saved
image archive was an **OCI image layout** (not classic `layer.tar`). The scan
produced all 10 expected findings for the two in-image fixtures, the comparison
script reported `missed=0 extra=0` and exited 0, and the team CBOM validator
accepted 10/10 findings. A negative-check image built without
`weak_service.elf` produced only the 3 `stripped_service.elf` findings; the
comparison reported 7 missed expected findings and exited 1 as required.

## Environment and commit

| Item | Value |
| --- | --- |
| Repository | `CryptoBOM-Guard-Member2-Code` |
| Branch | `member2/docker-e2e-verification` |
| Base / scanner commit | `5e4477ac880152c7efa946bb0feef976d0523893` (`team/integration/pre-release-merge`) |
| `binary-scanner` tree | `97daa3daf0d7ed01aad6813ef880456ccdab0b43` |
| Docker client | `Docker version 29.10.1, build c48360f` |
| Docker server | Docker Engine `29.10.1` (API `1.57`), Docker Desktop `4.102.0 (247973)`, `linux/amd64` |
| containerd / runc | `v2.4.2` / `1.5.3` |
| Image tag (positive) | `cbomguard-e2e:fresh` |
| Image ID (positive) | `sha256:dc614ec72859d434789ec5bbaf5aa075ebc14fc4f82599980fee7df9c9331761` |
| Image tag (negative) | `cbomguard-e2e:missing-weak` |
| Image ID (negative) | `sha256:daf910206490974d72df18604cbe517e3953be1efa0ed6ac6e0108fcdb6799cf` |

## Fixtures and temporary Docker context

The build context was created outside the repository at
`C:\Users\HP\AppData\Local\Temp\opencode\docker-e2e-verification` (WSL path
`/mnt/c/Users/HP/AppData/Local/Temp/opencode/docker-e2e-verification`).
`weak_service.elf` and `stripped_service.elf` were copied byte-for-byte from
`samples/mock-repo/binary_fixtures/`; `clean.txt` is a 51-byte ASCII file with
no cryptographic material. No `.tar` files are committed.

On this branch the expected container fixtures are named
`expected_findings_weak_image_classic.json` and
`expected_findings_weak_image_oci.json` (not `expected_findings_classic.json`
and `expected_findings_oci.json`). `samples/mock-repo/ANSWER_KEY.md` and those
files show that `weak_service.elf` is stored at the image root; the expected
`stripped_service.elf` rows from
`samples/mock-repo/binary_fixtures/expected_findings_binary_fixtures.json`
were mapped to the same root path. The root in-image paths match the fixture
JSON `file_path` values.

Positive `Dockerfile`:

```dockerfile
FROM scratch
COPY weak_service.elf /weak_service.elf
COPY stripped_service.elf /stripped_service.elf
COPY clean.txt /clean.txt
```

Negative-check `Dockerfile` (in
`C:\Users\HP\AppData\Local\Temp\opencode\docker-e2e-verification-missing`):

```dockerfile
FROM scratch
COPY stripped_service.elf /stripped_service.elf
COPY clean.txt /clean.txt
```

## Build, save, and archive format

Commands run in the positive temp context:

```powershell
docker build -t cbomguard-e2e:fresh .
docker save -o e2e.tar cbomguard-e2e:fresh
```

No network pulls were performed: the build used `FROM scratch` and only local
`COPY` steps. Docker's builder (`desktop-linux`) completed the three COPY
layers and exported the image.

`docker save` wrote an **OCI image layout**, not classic `layer.tar` layers:

- Archive entries: `oci-layout`, `index.json`, `manifest.json`,
  `blobs/sha256/<digest>`.
- `oci-layout`: `{"imageLayoutVersion":"1.0.0"}`.
- `index.json` media type: `application/vnd.oci.image.index.v1+json`.
- `manifest.json` lists layer blobs under `blobs/sha256/...`; there are no
  `*/layer.tar` entries.
- Positive `e2e.tar` SHA-256:
  `e63792a4de1766966089294de07e5b8ec415f1579011255eaa39b10d6644a6d2`.

The saved archive was scanned with the four in-image layer entries and the
scanner reported OCI layer IDs `246b82244382` and `436f6295392f` for
`weak_service.elf` and `stripped_service.elf` respectively.

## Scanner build and scan

Commands run from the repository/WSL environment (Cargo from `/home/shiva/.cargo/bin`):

```bash
cd binary-scanner
cargo build --release
./target/release/binary-signature-engine \
  --input "/mnt/c/Users/HP/AppData/Local/Temp/opencode/docker-e2e-verification/e2e.tar" \
  --signatures signatures.json \
  --format cbom \
  > "/mnt/c/Users/HP/AppData/Local/Temp/opencode/docker-e2e-verification/e2e-cbom.json"
```

Result: exit code 0, 10 findings (7 for `weak_service.elf`, 3 for
`stripped_service.elf`; none for `clean.txt`).

Non-fatal scanner stderr warning observed while reading this BuildKit OCI
archive:

```text
[warn] OCI layer ef05452075ed: reading archive entry: numeric field was not a number: orm=linu when getting cksum for {"_type":"https://in-toto.io/Statement/v1","predicateType":"https://slsa.dev/provenance/v1","subject
```

The warning concerns an in-toto/SLSA provenance attestation blob in the OCI
archive; the scan still exited 0 and emitted the complete expected finding set
listed below. The negative-check scan emitted the same non-fatal warning.

## Positive comparison

Command:

```bash
python samples/mock-repo/binary_fixtures/compare_docker_e2e.py \
  /mnt/c/Users/HP/AppData/Local/Temp/opencode/docker-e2e-verification/e2e-cbom.json
```

The script compares every CBOM finding field except `layer_id` as a multiset
(preserving duplicate SHA-1/RSA findings). It applies the documented raw-array
to CBOM projections to the expected rows (`file_path` -> `file`, binary
`source_type` -> `source: "binary"`, `warning` severity -> `medium`, and the
required nullable fields), verifies the classic and OCI container expectations
are identical after dropping `layer_id`, and counts any missed or extra
finding.

Output:

```text
Actual findings: 10
Expected findings: 10
Actual layer_id values ignored: 246b82244382, 436f6295392f
Expected container fixtures equivalent ignoring layer_id: expected_findings_weak_image_classic.json == expected_findings_weak_image_oci.json: yes
Missed findings (expected but not found) (0):
  (none)
Extra findings (found but not expected) (0):
  (none)
Summary: missed=0 extra=0
RESULT: PASS - exact finding multiset match ignoring only layer_id (after documented raw-to-CBOM field and severity projection)
```

Exit code: **0**.

### Match table (10/10)

| # | In-image file | Matched signature | Algorithm | Offset | Expected severity | CBOM severity | Layer ID ignored | Match |
| --- | --- | --- | --- | --- | --- | --- | --- | --- |
| 1 | `weak_service.elf` | `AES_SBOX_63_7C_77_7B` | AES | `0x40` | `info` | `info` | `246b82244382` | yes |
| 2 | `weak_service.elf` | `SHA1_INIT_H0` | SHA-1 | `0x48` | `high` | `high` | `246b82244382` | yes |
| 3 | `weak_service.elf` | `RSA_OID_1_2_840_113549_1_1_1` | RSA | `0x4C` | `warning` | `medium` | `246b82244382` | yes |
| 4 | `weak_service.elf` | `OPENSSL_MD5_INIT` | MD5 | — | `high` | `high` | `246b82244382` | yes |
| 5 | `weak_service.elf` | `OPENSSL_SHA1_INIT` | SHA-1 | — | `high` | `high` | `246b82244382` | yes |
| 6 | `weak_service.elf` | `OPENSSL_EVP_DES_CBC` | DES | — | `high` | `high` | `246b82244382` | yes |
| 7 | `weak_service.elf` | `OPENSSL_RSA_GENERATE_KEY` | RSA | — | `warning` | `medium` | `246b82244382` | yes |
| 8 | `stripped_service.elf` | `AES_SBOX_63_7C_77_7B` | AES | `0x40` | `info` | `info` | `436f6295392f` | yes |
| 9 | `stripped_service.elf` | `SHA1_INIT_H0` | SHA-1 | `0x48` | `high` | `high` | `436f6295392f` | yes |
| 10 | `stripped_service.elf` | `RSA_OID_1_2_840_113549_1_1_1` | RSA | `0x4C` | `warning` | `medium` | `436f6295392f` | yes |

The two expected container files contain the seven `weak_service.elf` rows
(listed as 7 rows in each of
`expected_findings_weak_image_classic.json` and
`expected_findings_weak_image_oci.json`, differing only in `layer_id`); the
three `stripped_service.elf` rows come from
`expected_findings_binary_fixtures.json`.

## Negative check (missing `weak_service.elf`)

Commands run in the negative temp context:

```powershell
docker build -t cbomguard-e2e:missing-weak .
docker save -o e2e-missing.tar cbomguard-e2e:missing-weak
```

The missing archive is also an OCI image layout (`index.json` +
`blobs/sha256/...`, no `layer.tar`) and its SHA-256 is
`485b9d45d9395798e279dabc9bf9b641782c8d5bbada36122e5367880b64e001`.
Scanning it with the same command emitted 3 findings (all
`stripped_service.elf`). Comparing against the same answer key:

```text
Actual findings: 3
Expected findings: 10
Actual layer_id values ignored: 436f6295392f
Expected container fixtures equivalent ignoring layer_id: expected_findings_weak_image_classic.json == expected_findings_weak_image_oci.json: yes
Missed findings (expected but not found) (7):
  [1x] weak_service.elf: AES | AES_SBOX_63_7C_77_7B | severity=info
  [1x] weak_service.elf: DES | OPENSSL_EVP_DES_CBC | severity=high
  [1x] weak_service.elf: MD5 | OPENSSL_MD5_INIT | severity=high
  [1x] weak_service.elf: RSA | RSA_OID_1_2_840_113549_1_1_1 | severity=medium
  [1x] weak_service.elf: RSA | OPENSSL_RSA_GENERATE_KEY | severity=medium
  [1x] weak_service.elf: SHA-1 | SHA1_INIT_H0 | severity=high
  [1x] weak_service.elf: SHA-1 | OPENSSL_SHA1_INIT | severity=high
Extra findings (found but not expected) (0):
  (none)
Summary: missed=7 extra=0
RESULT: FAIL
```

Exit code: **1** (non-zero as required), with the 7 missing findings reported.

## CBOM validation

Command:

```bash
python binary-scanner/examples/cbom/check_with_team_validator.py \
  "/mnt/c/Users/HP/Downloads/Intership infocat/CryptoBOM-Guard-Member2-Code" \
  "/mnt/c/Users/HP/AppData/Local/Temp/opencode/docker-e2e-verification/e2e-cbom.json"
```

Output:

```text
OK /mnt/c/Users/HP/AppData/Local/Temp/opencode/docker-e2e-verification/e2e-cbom.json: 10/10 findings accepted (10 unique after processor deduplication)
Total: 10/10 findings accepted
RESULT: PASS
```

Exit code: **0**. `schema-validation/validate_cbom.py` targets top-level
CycloneDX BOM documents with `specVersion`, while `--format cbom` emits the
CBOM findings-contract object (`{"findings": [...]}`), so the team findings
validator was used as allowed by the task.

## Committed artifacts

Only `samples/mock-repo/binary_fixtures/compare_docker_e2e.py` and this
evidence file are committed. The temporary Docker contexts, `e2e.tar`,
`e2e-missing.tar`, scan outputs, and logs remain outside the repository.

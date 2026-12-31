# CryptoBOM-Guard Remediation Bot

## Overview
Generates TLS remediation configurations for Nginx, Apache, Go and Java from validated security findings.

## Severity Handling
Accepts critical, high, medium, low, info and unknown severity. Unknown severity is preserved in structured recommendations and is not automatically promoted.

## Service Identification
Requires explicit service metadata. Services are not inferred from port numbers. Findings without sufficient metadata are safely skipped with a reason.

## Binary and Container Findings
Accepts binary and container-layer findings and generates structured,
review-only recommendations with status `review_required`.

- Preserves scanner provenance, including file path, offset, layer ID,
  matched signature, confidence and scanner.
- Does not invent host, port or service metadata.
- Does not generate service-specific remediation configurations for
  binary or container-layer findings.
- Signature presence alone does not establish active use or exploitability;
  manual review is required.
- GitHub publishing is blocked when review-required findings are present.

## Security
- Finding ID, host and issue validation.
- Path traversal and output containment protection.
- Symlink and non-regular-file rejection.
- Safe configuration and recommendation file handling.
- Duplicate publishing destination rejection.

## GitHub Publishing
Optional publishing of explicitly tracked current-run files to a dedicated timestamped repository directory through a pull request. Files are validated before GitHub changes. Pull requests require review.

## Testing
Run go test ./..., go vet ./... and go build -o /tmp/remediation-bot-check .

# Mixed-Report Remediation Test

Date: 31 December 2026
Mode: Dry run
Purpose: Verify that skipped findings do not prevent valid findings from being processed.

## Input
- INT-TLS-001: Valid nginx TLS 1.0 finding.
- INVALID-001: TLS finding missing its target service.

## Result
- Findings processed: 2
- Successful: 1
- Skipped: 1
- Review required: 0

## Verified behaviour
- INT-TLS-001 generated an nginx remediation configuration preview.
- INVALID-001 was skipped because its target service was missing.
- Both outcomes were preserved in structured recommendations JSON.
- No GitHub PR was created; this was a dry-run test.

## Evidence
- mixed-findings.json: Input report.
- recommendations.json: Structured results.

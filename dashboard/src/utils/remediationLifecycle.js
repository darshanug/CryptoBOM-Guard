/**
 * Evidence-backed remediation lifecycle validation and progress calculation.
 *
 * Lifecycle states:
 *   detected -> recommendation_generated -> pr_opened -> fix_applied -> rescan_verified
 *
 * Security & honesty guarantees:
 * - No cryptographic signature verification is claimed on lifecycle evidence.
 * - A generated recommendation never counts as applied or verified.
 * - A PR URL alone never counts as applied or verified.
 * - A missing finding from an incomplete scan never counts as verified.
 * - `rescan_verified` requires finding_id, target (repo/service/endpoint),
 *   fix_evidence, rescan_id, rescan_status === "complete",
 *   rescan_confirmed_absent === true, and non-empty evidence text.
 * - Conflicting records for the same finding_id are rejected conservatively.
 */

export const REMEDIATION_STATES = Object.freeze([
    "detected",
    "recommendation_generated",
    "pr_opened",
    "fix_applied",
    "rescan_verified"
]);

const VALID_STATE_SET = new Set(REMEDIATION_STATES);
const STATE_RANK = Object.freeze({
    detected: 0,
    recommendation_generated: 1,
    pr_opened: 2,
    fix_applied: 3,
    rescan_verified: 4
});

function nonEmptyString(value) {
    return typeof value === "string" && value.trim().length > 0;
}

export function validateLifecycleRecord(record) {
    if (!record || typeof record !== "object" || Array.isArray(record)) {
        return { valid: false, reason: "record must be an object" };
    }
    if (!nonEmptyString(record.finding_id)) {
        return { valid: false, reason: "missing stable finding_id" };
    }
    const id = record.finding_id.trim();
    const status = typeof record.status === "string" ? record.status.trim() : "";
    if (!VALID_STATE_SET.has(status)) {
        return { valid: false, reason: `invalid status: ${record.status}` };
    }

    if (status === "fix_applied") {
        if (!nonEmptyString(record.fix_evidence)) {
            return { valid: false, reason: "fix_applied requires non-empty fix_evidence" };
        }
        if (!nonEmptyString(record.target)) {
            return { valid: false, reason: "fix_applied requires target (repo/service/endpoint)" };
        }
    }

    if (status === "rescan_verified") {
        if (!nonEmptyString(record.target)) {
            return { valid: false, reason: "rescan_verified requires target (repo/service/endpoint)" };
        }
        if (!nonEmptyString(record.fix_evidence)) {
            return { valid: false, reason: "rescan_verified requires fix_evidence" };
        }
        if (!nonEmptyString(record.rescan_id)) {
            return { valid: false, reason: "rescan_verified requires rescan_id" };
        }
        if (record.rescan_status !== "complete") {
            return { valid: false, reason: "rescan_verified requires rescan_status === 'complete'" };
        }
        if (record.rescan_confirmed_absent !== true) {
            return {
                valid: false,
                reason: "rescan_verified requires rescan_confirmed_absent === true"
            };
        }
        if (!nonEmptyString(record.evidence)) {
            return { valid: false, reason: "rescan_verified requires non-empty evidence summary" };
        }
    }

    return { valid: true, id, status };
}

export function parseRemediationLifecycle(cbom) {
    const props = cbom?.metadata?.properties;
    if (!Array.isArray(props)) {
        return [];
    }
    const records = [];
    for (const prop of props) {
        if (!prop || prop.name !== "cryptobom-guard:remediation_lifecycle") {
            continue;
        }
        if (typeof prop.value !== "string") {
            continue;
        }
        try {
            const parsed = JSON.parse(prop.value);
            if (Array.isArray(parsed)) {
                records.push(...parsed);
            } else if (parsed && typeof parsed === "object") {
                records.push(parsed);
            }
        } catch {
            // Preserve invalid payload marker so summarizeRemediationProgress surfaces it.
            records.push({ malformed: prop.value });
        }
    }
    return records;
}

export function summarizeRemediationProgress({
    baselineFindingIds = [],
    lifecycleRecords = [],
    currentScanStatus = "unverified"
} = {}) {
    const counts = {
        detected: 0,
        recommendation_generated: 0,
        pr_opened: 0,
        fix_applied: 0,
        rescan_verified: 0
    };
    const invalidRecords = [];
    const byId = new Map();

    for (const record of Array.isArray(lifecycleRecords) ? lifecycleRecords : []) {
        const check = validateLifecycleRecord(record);
        if (!check.valid) {
            invalidRecords.push({ record, reason: check.reason });
            continue;
        }
        const existing = byId.get(check.id);
        if (existing) {
            // Conflicting identity records: keep the more conservative status.
            if (
                existing.target &&
                record.target &&
                existing.target.trim() !== record.target.trim()
            ) {
                invalidRecords.push({
                    record,
                    reason: `conflicting target for ${check.id}: ${existing.target} vs ${record.target}`
                });
                continue;
            }
            if (STATE_RANK[check.status] < STATE_RANK[existing.status]) {
                byId.set(check.id, { ...record, finding_id: check.id, status: check.status });
            }
            continue;
        }
        byId.set(check.id, { ...record, finding_id: check.id, status: check.status });
    }

    const baselineSet = new Set(
        (Array.isArray(baselineFindingIds) ? baselineFindingIds : [])
            .filter(nonEmptyString)
            .map(id => id.trim())
    );
    for (const id of byId.keys()) {
        baselineSet.add(id);
    }

    const entries = [];
    for (const id of Array.from(baselineSet).sort()) {
        const rec = byId.get(id);
        let status = rec ? rec.status : "detected";
        if (status === "rescan_verified" && currentScanStatus === "incomplete") {
            status = "fix_applied";
        }
        counts[status] += 1;
        entries.push({
            finding_id: id,
            status,
            target: rec?.target ?? null,
            evidence: rec?.evidence ?? null,
            pr_url: rec?.pr_url ?? null,
            rescan_id: rec?.rescan_id ?? null,
            rescan_status: rec?.rescan_status ?? null
        });
    }

    const totalBaseline = baselineSet.size;
    const verifiedCount = counts.rescan_verified;
    return {
        totalBaseline,
        verifiedCount,
        verifiedPercent: totalBaseline > 0 ? (verifiedCount / totalBaseline) * 100 : null,
        counts,
        entries,
        invalidRecords
    };
}

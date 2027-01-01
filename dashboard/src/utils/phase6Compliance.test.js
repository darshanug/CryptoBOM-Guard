import assert from "node:assert/strict";
import test from "node:test";
import { buildGraph } from "./graphBuilder.js";
import { calculateQuantumMetrics } from "./quantumMetrics.js";
import {
    parseRemediationLifecycle,
    summarizeRemediationProgress,
    validateLifecycleRecord
} from "./remediationLifecycle.js";

test("native CycloneDX dependencies are consumed without inflating asset counts", () => {
    const assets = [
        { id: "a1", algorithm: "MD5", quantumStatus: "broken", riskScore: 80, severity: "high" }
    ];
    const nativeCbom = {
        components: [
            { type: "application", "bom-ref": "app:repo-a/api", name: "api" },
            { type: "library", "bom-ref": "lib:hashlib", name: "hashlib" },
            { type: "cryptographic-asset", "bom-ref": "a1", name: "MD5" }
        ],
        dependencies: [
            { ref: "app:repo-a/api", dependsOn: ["lib:hashlib", "a1"] },
            { ref: "lib:hashlib", dependsOn: ["a1"] }
        ]
    };

    const graph = buildGraph(assets, nativeCbom);
    assert.equal(graph.nodes.filter(n => n.type === "asset").length, 1);
    assert.equal(graph.nodes.filter(n => n.type === "service").length, 1);
    assert.equal(graph.nodes.filter(n => n.type === "library").length, 1);
    assert.equal(graph.links.length, 3);
    assert.ok(graph.links.every(l => l.origin === "native"));

    const metrics = calculateQuantumMetrics(assets);
    assert.equal(metrics.total, 1);
});

test("same-name services from different repositories do not collide in legacy fallback", () => {
    const assets = [
        { id: "1", algorithm: "MD5", service: "api", repository: "org/repo-a" },
        { id: "2", algorithm: "SHA-1", service: "api", repository: "org/repo-b" }
    ];
    const graph = buildGraph(assets);
    const serviceNodes = graph.nodes.filter(n => n.type === "service");
    assert.equal(serviceNodes.length, 2);
    assert.ok(graph.links.every(l => l.origin === "inferred"));
});

test("remediation lifecycle enforces evidence and preserves verified history", () => {
    assert.equal(validateLifecycleRecord({ finding_id: "F1", status: "recommendation_generated" }).valid, true);
    assert.equal(validateLifecycleRecord({ finding_id: "F1", status: "pr_opened", pr_url: "https://example.test/pr/1" }).valid, true);
    assert.equal(validateLifecycleRecord({ finding_id: "F1", status: "fix_applied" }).valid, false);
    assert.equal(validateLifecycleRecord({ finding_id: "F1", status: "rescan_verified" }).valid, false);
    assert.equal(
        validateLifecycleRecord({
            finding_id: "F1",
            status: "rescan_verified",
            rescan_status: "incomplete",
            evidence: "missing"
        }).valid,
        false
    );
    assert.equal(
        validateLifecycleRecord({
            finding_id: "F-OLD",
            status: "rescan_verified",
            target: "org/repo:api",
            fix_evidence: "commit abc1234",
            rescan_id: "scan-2027-01-01",
            rescan_status: "complete",
            rescan_confirmed_absent: true,
            evidence: "rescan-2027-01-01.json: finding absent"
        }).valid,
        true
    );
    // Missing fix_evidence / rescan_id / target / rescan_confirmed_absent must fail
    assert.equal(
        validateLifecycleRecord({
            finding_id: "F-NO-ABSENT",
            status: "rescan_verified",
            target: "org/repo:api",
            fix_evidence: "commit abc1234",
            rescan_id: "scan-1",
            rescan_status: "complete",
            evidence: "missing confirmation flag"
        }).valid,
        false
    );

    const parsedFromCbom = parseRemediationLifecycle({
        metadata: {
            properties: [
                {
                    name: "cryptobom-guard:remediation_lifecycle",
                    value: JSON.stringify([{ finding_id: "F1", status: "recommendation_generated" }])
                }
            ]
        }
    });
    assert.equal(parsedFromCbom.length, 1);

    const summary = summarizeRemediationProgress({
        baselineFindingIds: ["F1", "F2"],
        lifecycleRecords: [
            { finding_id: "F1", status: "recommendation_generated" },
            { finding_id: "F2", status: "pr_opened", pr_url: "https://example.test/pr/2" },
            {
                finding_id: "F-OLD",
                status: "rescan_verified",
                target: "org/repo:api",
                fix_evidence: "commit abc1234",
                rescan_id: "scan-2027-01-01",
                rescan_status: "complete",
                rescan_confirmed_absent: true,
                evidence: "verified complete rescan"
            },
            { finding_id: "F-BAD", status: "rescan_verified", rescan_status: "incomplete" }
        ]
    });

    // Recommendation and PR URL alone do NOT count as verified remediation.
    assert.equal(summary.totalBaseline, 3);
    assert.equal(summary.verifiedCount, 1);
    assert.equal(summary.counts.recommendation_generated, 1);
    assert.equal(summary.counts.pr_opened, 1);
    assert.equal(summary.invalidRecords.length, 1);
});

test("quantum metrics handle empty inventories and do not inflate readiness with unknown assets", () => {
    const empty = calculateQuantumMetrics([]);
    assert.equal(empty.total, 0);
    assert.equal(empty.coverage, null);

    const mixed = calculateQuantumMetrics([
        { quantumClassification: "post-quantum" },
        { quantumClassification: "shor-vulnerable" },
        { quantumClassification: "not-assessed" }
    ]);
    assert.equal(mixed.total, 3);
    assert.equal(mixed.assessed, 2);
    assert.equal(mixed.postQuantum, 1);
    assert.equal(mixed.notAssessed, 1);
});

test("genuine hybrid-e2e lifecycle record maps TLS-127-0-0-1-8460-002F cleanly", () => {
    const genuineRecord = {
        finding_id: "TLS-127-0-0-1-8460-002F",
        status: "rescan_verified",
        target: "127.0.0.1:8460",
        pr_url: "https://github.com/Afifafirdous/cryptobom-remediation-test/pull/3",
        fix_evidence: "evidence/member3-final/hybrid-e2e/after/after.conf (nginx -t passed)",
        rescan_id: "hybrid-e2e-after-tls-findings",
        rescan_status: "complete",
        rescan_confirmed_absent: true,
        evidence: "TLS 1.0 rejected; TLS 1.3 X25519MLKEM768 observed (RSA-2048 cert remains Shor-vulnerable, residual risk 68 high)"
    };
    assert.equal(validateLifecycleRecord(genuineRecord).valid, true);
    const summary = summarizeRemediationProgress({
        baselineFindingIds: ["TLS-127-0-0-1-8460-002F", "TLS-127-0-0-1-8460-1302"],
        lifecycleRecords: [genuineRecord],
        currentScanStatus: "complete"
    });
    assert.equal(summary.totalBaseline, 2);
    assert.equal(summary.verifiedCount, 1);
    assert.equal(summary.verifiedPercent, 50);
});

import test from "node:test";
import assert from "node:assert/strict";

import {
    calculateQuantumMetrics
} from "../src/utils/quantumMetrics.js";

import {
    parseCBOM
} from "../src/utils/cbomParser.js";

import {
    createSnapshot
} from "../src/utils/scanHistory.js";

test("counts Shor-vulnerable assets", () => {
    const result = calculateQuantumMetrics([
        { quantumClassification: "shor-vulnerable" }
    ]);

    assert.equal(result.shorVulnerable, 1);
    assert.equal(result.coverage, 100);
});

test("counts Grover-impacted assets", () => {
    const result = calculateQuantumMetrics([
        { quantumClassification: "grover-impacted" }
    ]);

    assert.equal(result.groverImpacted, 1);
});

test("not-assessed assets are excluded from coverage", () => {
    const result = calculateQuantumMetrics([
        { quantumClassification: "not-assessed" }
    ]);

    assert.equal(result.notAssessed, 1);
    assert.equal(result.coverage, 0);
});

test("missing classifications remain unclassified", () => {
    const result = calculateQuantumMetrics([{}]);

    assert.equal(result.unclassified, 1);
    assert.equal(result.coverage, 0);
});

test("unsupported classifications remain unclassified", () => {
    const result = calculateQuantumMetrics([
        { quantumClassification: "invalid" }
    ]);

    assert.equal(result.unclassified, 1);
});

test("empty inventory has unavailable coverage", () => {
    const result = calculateQuantumMetrics([]);

    assert.equal(result.coverage, null);
});

test("calculates mixed classification coverage", () => {
    const result = calculateQuantumMetrics([
        { quantumClassification: "shor-vulnerable" },
        { quantumClassification: "grover-impacted" },
        { quantumClassification: "not-assessed" },
        {}
    ]);

    assert.equal(result.total, 4);
    assert.equal(result.assessed, 2);
    assert.equal(result.coverage, 50);
});

test("reproduces actual integration distribution", () => {
    const assets = [
        ...Array.from({ length: 8 }, () => ({
            quantumClassification: "shor-vulnerable"
        })),
        ...Array.from({ length: 16 }, () => ({
            quantumClassification: "grover-impacted"
        })),
        ...Array.from({ length: 14 }, () => ({}))
    ];

    const result = calculateQuantumMetrics(assets);

    assert.equal(result.total, 38);
    assert.equal(result.assessed, 24);
    assert.equal(result.coverage.toFixed(2), "63.16");
});

test("parser preserves quantum risk metadata", () => {
    const bom = {
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        components: [{
            type: "cryptographic-asset",
            name: "RSA",
            properties: [
                {
                    name: "cryptobom-guard:risk_level",
                    value: "critical"
                },
                {
                    name: "cryptobom-guard:quantum_classification",
                    value: "shor-vulnerable"
                },
                {
                    name: "cryptobom-guard:quantum_exposure_score",
                    value: "85"
                },
                {
                    name: "cryptobom-guard:risk_methodology",
                    value: "cryptobom-risk-v1"
                }
            ]
        }]
    };

    const [asset] = parseCBOM(bom);

    assert.equal(asset.riskLevel, "critical");
    assert.equal(asset.quantumClassification, "shor-vulnerable");
    assert.equal(asset.quantumExposureScore, 85);
    assert.equal(asset.riskMethodology, "cryptobom-risk-v1");
});

test("historical snapshot preserves assessment coverage", () => {
    const snapshot = createSnapshot([
        {
            riskScore: 88,
            quantumClassification: "shor-vulnerable"
        },
        {}
    ], "2026-12-29T00:00:00Z");

    assert.equal(snapshot.quantumCoverage, 50);
});

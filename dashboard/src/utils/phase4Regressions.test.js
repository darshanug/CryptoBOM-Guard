import test from "node:test";
import assert from "node:assert/strict";
import { parseCBOM } from "./cbomParser.js";
import { calculateServiceRisks } from "./serviceRisks.js";
import { calculateQuantumMetrics } from "./quantumMetrics.js";

test("parseCBOM preserves risk_formula_version, risk_reason, sensitivity and retention", () => {
    const assets = parseCBOM({
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        components: [
            {
                type: "cryptographic-asset",
                "bom-ref": "ref-1",
                name: "RSA",
                cryptoProperties: { assetType: "algorithm" },
                properties: [
                    { name: "cryptobom-guard:service", value: "payment-service" },
                    { name: "cryptobom-guard:risk_score", value: "100" },
                    { name: "cryptobom-guard:risk_level", value: "critical" },
                    { name: "cryptobom-guard:risk_formula_version", value: "cryptobom-risk-v2" },
                    { name: "cryptobom-guard:risk_reason", value: "Base severity high with 20yr retention" },
                    { name: "cryptobom-guard:data_sensitivity", value: "high" },
                    { name: "cryptobom-guard:retention_years", value: "20" }
                ]
            }
        ]
    });

    assert.equal(assets.length, 1);
    assert.equal(assets[0].riskFormulaVersion, "cryptobom-risk-v2");
    assert.equal(assets[0].riskReason, "Base severity high with 20yr retention");
    assert.equal(assets[0].dataSensitivity, "high");
    assert.equal(assets[0].retentionYears, 20);
});

test("calculateServiceRisks carries riskLevel, driverAlgorithm and driverReason", () => {
    const ranked = calculateServiceRisks([
        {
            service: "payment-service",
            assetType: "algorithm",
            algorithm: "RSA",
            riskScore: 100,
            riskLevel: "critical",
            riskReason: "RSA-1024 on sensitive payment data"
        },
        {
            service: "payment-service",
            assetType: "algorithm",
            algorithm: "AES-GCM",
            riskScore: 32,
            riskLevel: "low",
            riskReason: "AES-256 margin"
        }
    ]);

    assert.equal(ranked.length, 1);
    assert.equal(ranked[0].highestRisk, 100);
    assert.equal(ranked[0].riskLevel, "critical");
    assert.equal(ranked[0].driverAlgorithm, "RSA");
    assert.equal(ranked[0].driverReason, "RSA-1024 on sensitive payment data");
});

test("calculateQuantumMetrics counts hybrid-pq and post-quantum in assessed coverage", () => {
    const metrics = calculateQuantumMetrics([
        { quantumClassification: "shor-vulnerable" },
        { quantumClassification: "grover-impacted" },
        { quantumClassification: "hybrid-pq" },
        { quantumClassification: "post-quantum" },
        { quantumClassification: "not-assessed" }
    ]);

    assert.equal(metrics.total, 5);
    assert.equal(metrics.shorVulnerable, 1);
    assert.equal(metrics.groverImpacted, 1);
    assert.equal(metrics.hybridPq, 1);
    assert.equal(metrics.postQuantum, 1);
    assert.equal(metrics.notAssessed, 1);
    assert.equal(metrics.unclassified, 0);
    assert.equal(metrics.assessed, 4);
    assert.equal(metrics.coverage, 80);
});


import test from "node:test";
import assert from "node:assert/strict";
import { calculateRiskMetrics } from "../src/utils/riskMetrics.js";

test("all safe assets produce 100 percent readiness", () => {
    const result = calculateRiskMetrics([
        { quantumStatus: "safe" },
        { quantumStatus: "safe" }
    ]);

    assert.equal(result.readiness, 100);
});

test("vulnerable assets produce zero readiness", () => {
    const result = calculateRiskMetrics([
        { quantumStatus: "vulnerable" }
    ]);

    assert.equal(result.readiness, 0);
});

test("calculates mixed classification counts", () => {
    const result = calculateRiskMetrics([
        { quantumStatus: "safe" },
        { quantumStatus: "vulnerable" },
        { quantumStatus: "broken" }
    ]);

    assert.equal(result.safe, 1);
    assert.equal(result.vulnerable, 1);
    assert.equal(result.broken, 1);
    assert.equal(result.classified, 3);
});

test("calculates mixed readiness", () => {
    const result = calculateRiskMetrics([
        { quantumStatus: "safe" },
        { quantumStatus: "broken" }
    ]);

    assert.equal(result.readiness, 50);
});

test("missing classifications remain unknown", () => {
    const result = calculateRiskMetrics([{}, {}, {}]);

    assert.equal(result.unknown, 3);
    assert.equal(result.readiness, null);
    assert.equal(result.coverage, 0);
});

test("handles partial classification", () => {
    const result = calculateRiskMetrics([
        { quantumStatus: "safe" },
        {}
    ]);

    assert.equal(result.coverage, 50);
    assert.equal(result.readiness, null);
});

test("handles empty inventory", () => {
    const result = calculateRiskMetrics([]);

    assert.equal(result.total, 0);
    assert.equal(result.readiness, null);
    assert.equal(result.coverage, null);
});

test("handles invalid classification", () => {
    const result = calculateRiskMetrics([
        { quantumStatus: "invalid" }
    ]);

    assert.equal(result.unknown, 1);
    assert.equal(result.readiness, null);
});

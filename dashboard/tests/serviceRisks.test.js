import test from "node:test";
import assert from "node:assert/strict";
import { calculateServiceRisks } from "../src/utils/serviceRisks.js";

test("groups assets by service", () => {
    const result = calculateServiceRisks([
        { service: "payment", riskScore: 90 },
        { service: "payment", riskScore: 70 }
    ]);

    assert.equal(result.length, 1);
    assert.equal(result[0].assetCount, 2);
    assert.equal(result[0].highestRisk, 90);
});

test("ranks highest risk first", () => {
    const result = calculateServiceRisks([
        { service: "web", riskScore: 40 },
        { service: "payment", riskScore: 95 }
    ]);

    assert.equal(result[0].name, "payment");
});

test("does not invent service ownership", () => {
    assert.deepEqual(calculateServiceRisks([
        { file: "app.py", riskScore: 90 },
        { host: "localhost", riskScore: 80 }
    ]), []);
});

test("preserves missing scores", () => {
    const result = calculateServiceRisks([
        { service: "web", riskScore: null }
    ]);

    assert.equal(result[0].highestRisk, null);
    assert.equal(result[0].unscoredCount, 1);
});

test("preserves zero scores", () => {
    const result = calculateServiceRisks([
        { service: "web", riskScore: 0 }
    ]);

    assert.equal(result[0].highestRisk, 0);
    assert.equal(result[0].scoredCount, 1);
});

test("rejects invalid scores", () => {
    const result = calculateServiceRisks([
        { service: "web", riskScore: 101 },
        { service: "web", riskScore: -1 },
        { service: "web", riskScore: "90" },
        { service: "web", riskScore: NaN }
    ]);

    assert.equal(result[0].highestRisk, null);
    assert.equal(result[0].unscoredCount, 4);
});

test("deduplicates algorithms and excludes certificates", () => {
    const result = calculateServiceRisks([
        { service: "web", assetType: "algorithm", algorithm: "RSA" },
        { service: "web", assetType: "algorithm", algorithm: "RSA" },
        { service: "web", assetType: "algorithm", algorithm: "AES" },
        { service: "web", assetType: "certificate", algorithm: "CN=localhost" }
    ]);

    assert.deepEqual(result[0].algorithms, ["AES", "RSA"]);
});

test("handles empty inventory", () => {
    assert.deepEqual(calculateServiceRisks([]), []);
});

import test from "node:test";
import assert from "node:assert/strict";

import { parseCBOM } from "../src/utils/cbomParser.js";
import { calculateRiskMetrics } from "../src/utils/riskMetrics.js";

function createCBOM(statuses) {
    return {
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        components: statuses.map((status, index) => ({
            type: "cryptographic-asset",
            "bom-ref": `asset-${index}`,
            name: "Test asset",
            cryptoProperties: {
                assetType: "algorithm"
            },
            properties: status === null ? [] : [
                {
                    name: "cryptobom-guard:quantum_status",
                    value: status
                }
            ]
        }))
    };
}

test("parser preserves quantum safety status", () => {
    const assets = parseCBOM(createCBOM([
        "safe", "vulnerable", "broken", "unknown"
    ]));

    assert.deepEqual(
        assets.map(asset => asset.quantumStatus),
        ["safe", "vulnerable", "broken", "unknown"]
    );
});

test("fully classified inventory calculates readiness", () => {
    const assets = parseCBOM(createCBOM([
        "safe", "safe", "vulnerable", "broken"
    ]));

    assert.equal(calculateRiskMetrics(assets).readiness, 50);
});

test("missing safety classification remains unknown", () => {
    const assets = parseCBOM(createCBOM([null]));

    assert.equal(assets[0].quantumStatus, null);
    assert.equal(calculateRiskMetrics(assets).readiness, null);
});

test("partial classification does not imply readiness", () => {
    const assets = parseCBOM(createCBOM([
        "safe", "unknown"
    ]));

    assert.equal(calculateRiskMetrics(assets).readiness, null);
});

test("invalid status cannot inflate readiness", () => {
    const assets = parseCBOM(createCBOM([
        "safe", "invalid"
    ]));

    assert.equal(calculateRiskMetrics(assets).readiness, null);
});

test("fully vulnerable inventory has zero readiness", () => {
    const assets = parseCBOM(createCBOM([
        "vulnerable", "broken"
    ]));

    assert.equal(calculateRiskMetrics(assets).readiness, 0);
});

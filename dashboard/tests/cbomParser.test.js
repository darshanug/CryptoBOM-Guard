
import test from "node:test";
import assert from "node:assert/strict";
import { parseCBOM } from "../src/utils/cbomParser.js";

function createCBOM(properties = []) {
    return {
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        components: [
            {
                type: "cryptographic-asset",
                "bom-ref": "asset-1",
                name: "RSA",
                cryptoProperties: {
                    assetType: "algorithm"
                },
                properties
            }
        ]
    };
}

test("parses a valid CBOM", () => {
    const assets = parseCBOM(createCBOM());

    assert.equal(assets.length, 1);
    assert.equal(assets[0].algorithm, "RSA");
    assert.equal(assets[0].id, "asset-1");
});

test("extracts numeric risk score", () => {
    const assets = parseCBOM(createCBOM([
        {
            name: "cryptobom-guard:risk_score",
            value: "85"
        }
    ]));

    assert.equal(assets[0].riskScore, 85);
});

test("preserves zero risk score", () => {
    const assets = parseCBOM(createCBOM([
        {
            name: "cryptobom-guard:risk_score",
            value: "0"
        }
    ]));

    assert.equal(assets[0].riskScore, 0);
});

test("handles missing risk score", () => {
    const assets = parseCBOM(createCBOM());

    assert.equal(assets[0].riskScore, null);
});

test("handles invalid numeric values", () => {
    const assets = parseCBOM(createCBOM([
        {
            name: "cryptobom-guard:risk_score",
            value: "invalid"
        }
    ]));

    assert.equal(assets[0].riskScore, null);
});

test("extracts key size", () => {
    const assets = parseCBOM(createCBOM([
        {
            name: "cryptobom-guard:key_size",
            value: "2048"
        }
    ]));

    assert.equal(assets[0].keySize, 2048);
});

test("rejects invalid CBOM format", () => {
    assert.throws(() => parseCBOM({}));
});

test("rejects unsupported schema version", () => {
    const cbom = createCBOM();

    cbom.specVersion = "1.5";

    assert.throws(() => parseCBOM(cbom));
});

test("ignores non-cryptographic components", () => {
    const cbom = createCBOM();

    cbom.components.push({
        type: "application",
        name: "Example App"
    });

    assert.equal(parseCBOM(cbom).length, 1);
});

test("handles empty component list", () => {
    const cbom = createCBOM();

    cbom.components = [];

    assert.deepEqual(parseCBOM(cbom), []);
});

test("rejects risk score above 100", () => {
    const assets = parseCBOM(createCBOM([
        {
            name: "cryptobom-guard:risk_score",
            value: "150"
        }
    ]));

    assert.equal(assets[0].riskScore, null);
});

test("rejects negative risk score", () => {
    const assets = parseCBOM(createCBOM([
        {
            name: "cryptobom-guard:risk_score",
            value: "-20"
        }
    ]));

    assert.equal(assets[0].riskScore, null);
});

test("accepts decimal risk score", () => {
    const assets = parseCBOM(createCBOM([
        {
            name: "cryptobom-guard:risk_score",
            value: "75.5"
        }
    ]));

    assert.equal(assets[0].riskScore, 75.5);
});

test("rejects negative key size", () => {
    const assets = parseCBOM(createCBOM([
        {
            name: "cryptobom-guard:key_size",
            value: "-2048"
        }
    ]));

    assert.equal(assets[0].keySize, null);
});

test("rejects fractional key size", () => {
    const assets = parseCBOM(createCBOM([
        {
            name: "cryptobom-guard:key_size",
            value: "128.5"
        }
    ]));

    assert.equal(assets[0].keySize, null);
});

test("rejects invalid line number", () => {
    const assets = parseCBOM(createCBOM([
        {
            name: "cryptobom-guard:line",
            value: "0"
        }
    ]));

    assert.equal(assets[0].line, null);
});

test("handles missing properties safely", () => {
    const cbom = createCBOM();

    delete cbom.components[0].properties;

    const assets = parseCBOM(cbom);

    assert.equal(assets[0].riskScore, null);
});

test("handles malformed properties safely", () => {
    const cbom = createCBOM();

    cbom.components[0].properties = "invalid";

    const assets = parseCBOM(cbom);

    assert.equal(assets[0].riskScore, null);
});

test("ignores null components", () => {
    const cbom = createCBOM();

    cbom.components.push(null);

    assert.equal(parseCBOM(cbom).length, 1);
});

test("rejects boolean risk score", () => {
    const assets = parseCBOM(createCBOM([
        {
            name: "cryptobom-guard:risk_score",
            value: true
        }
    ]));

    assert.equal(assets[0].riskScore, null);
});

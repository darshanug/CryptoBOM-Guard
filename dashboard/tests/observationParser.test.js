import test from "node:test";
import assert from "node:assert/strict";
import { parseObservations } from "../src/utils/observationParser.js";

function report(finding) {
    return {
        metadata: {
            properties: [{
                name: "cryptobom-guard:observation",
                value: JSON.stringify(finding)
            }]
        }
    };
}

test("missing metadata returns empty observations", () => {
    assert.deepEqual(parseObservations({}), []);
});

test("library import observation is preserved", () => {
    const result = parseObservations(report({
        algorithm: "(library import)",
        source: "static",
        severity: "info"
    }));

    assert.equal(result.length, 1);
    assert.equal(result[0].algorithm, "(library import)");
    assert.equal(result[0].severity, "info");
});

test("weak key size is preserved", () => {
    const result = parseObservations(report({
        algorithm: "Asymmetric key size",
        key_size: 1024,
        severity: "high"
    }));

    assert.equal(result[0].keySize, 1024);
    assert.equal(result[0].severity, "high");
});

test("TLS configuration evidence is preserved", () => {
    const result = parseObservations(report({
        algorithm: "TLS legacy rule",
        evidence: "TLSv1 configuration",
        file: "sample.py",
        line: 37
    }));

    assert.equal(result[0].evidence, "TLSv1 configuration");
    assert.equal(result[0].line, 37);
});

test("unrelated metadata is ignored", () => {
    const result = parseObservations({
        metadata: {
            properties: [{
                name: "unrelated",
                value: "test"
            }]
        }
    });

    assert.deepEqual(result, []);
});

test("invalid observation object is rejected", () => {
    assert.throws(() => parseObservations(report(null)));
});

test("malformed observation JSON is rejected", () => {
    assert.throws(() => parseObservations({
        metadata: {
            properties: [{
                name: "cryptobom-guard:observation",
                value: "{invalid"
            }]
        }
    }));
});

test("invalid metadata properties are rejected", () => {
    assert.throws(() => parseObservations({
        metadata: { properties: "invalid" }
    }));
});

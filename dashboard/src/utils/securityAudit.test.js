import test from "node:test";
import assert from "node:assert/strict";
import { parseCBOM, parseScanStatus } from "./cbomParser.js";
import { calculateRiskMetrics } from "./riskMetrics.js";
import { createSnapshot } from "./scanHistory.js";
import { parseObservations } from "./observationParser.js";
import {
    MIN_REFRESH_INTERVAL_MS,
    normalizeRefreshInterval,
    readResponseTextBounded
} from "../hooks/useCBOM.js";

test("parseCBOM rejects duplicate bom-ref identifiers", () => {
    assert.throws(() => {
        parseCBOM({
            bomFormat: "CycloneDX",
            specVersion: "1.6",
            components: [
                { type: "cryptographic-asset", "bom-ref": "dup-1", name: "RSA" },
                { type: "cryptographic-asset", "bom-ref": "dup-1", name: "AES" }
            ]
        });
    }, /Duplicate bom-ref identifier/);
});

test("parseCBOM rejects component lists exceeding resource limit", () => {
    const components = Array.from({ length: 5001 }, (_, i) => ({
        type: "cryptographic-asset",
        "bom-ref": `ref-${i}`,
        name: "AES"
    }));
    assert.throws(() => {
        parseCBOM({
            bomFormat: "CycloneDX",
            specVersion: "1.6",
            components
        });
    }, /exceeds limit/);
});

test("parseObservations rejects non-string observation values", () => {
    assert.throws(() => {
        parseObservations({
            metadata: {
                properties: [
                    { name: "cryptobom-guard:observation", value: { algorithm: "MD5" } }
                ]
            }
        });
    }, /Invalid scanner observation value/);
});

test("parseObservations sanitizes negative and zero line/key_size to null", () => {
    const result = parseObservations({
        metadata: {
            properties: [
                {
                    name: "cryptobom-guard:observation",
                    value: JSON.stringify({
                        algorithm: "RSA",
                        line: -5,
                        key_size: 0
                    })
                }
            ]
        }
    });
    assert.equal(result.length, 1);
    assert.equal(result[0].line, null);
    assert.equal(result[0].keySize, null);
});

test("parseObservations rejects excessive observation counts", () => {
    const properties = Array.from({ length: 5001 }, () => ({
        name: "cryptobom-guard:observation",
        value: JSON.stringify({ algorithm: "MD5" })
    }));
    assert.throws(() => {
        parseObservations({ metadata: { properties } });
    }, /exceeds limit/);
});

test("readResponseTextBounded cancels reader when streamed response exceeds limit", async () => {
    let cancelled = false;
    let released = false;
    const chunks = [new Uint8Array(6), new Uint8Array(6)];
    let index = 0;
    const response = {
        headers: { get: () => null },
        body: {
            getReader: () => ({
                read: async () =>
                    index < chunks.length
                        ? { done: false, value: chunks[index++] }
                        : { done: true, value: undefined },
                cancel: async () => { cancelled = true; },
                releaseLock: () => { released = true; }
            })
        }
    };

    await assert.rejects(
        () => readResponseTextBounded(response, 10),
        /exceeds maximum allowed size/
    );
    assert.equal(cancelled, true);
    assert.equal(released, true);
});

test("readResponseTextBounded decodes valid multi-chunk UTF-8 streamed response", async () => {
    const encoder = new TextEncoder();
    const bytes = encoder.encode('{"name":"CryptoBOM — valid ✓"}');
    const mid = Math.floor(bytes.length / 2);
    const chunks = [bytes.slice(0, mid), bytes.slice(mid)];
    let index = 0;
    const response = {
        headers: { get: () => String(bytes.length) },
        body: {
            getReader: () => ({
                read: async () =>
                    index < chunks.length
                        ? { done: false, value: chunks[index++] }
                        : { done: true, value: undefined },
                cancel: async () => {},
                releaseLock: () => {}
            })
        }
    };

    const text = await readResponseTextBounded(response, 1024);
    assert.equal(text, '{"name":"CryptoBOM — valid ✓"}');
});

test("normalizeRefreshInterval guards NaN, Infinity, negative and non-numeric values", () => {
    assert.equal(normalizeRefreshInterval(NaN), MIN_REFRESH_INTERVAL_MS);
    assert.equal(normalizeRefreshInterval(Infinity), MIN_REFRESH_INTERVAL_MS);
    assert.equal(normalizeRefreshInterval(-Infinity), MIN_REFRESH_INTERVAL_MS);
    assert.equal(normalizeRefreshInterval(0), MIN_REFRESH_INTERVAL_MS);
    assert.equal(normalizeRefreshInterval(-500), MIN_REFRESH_INTERVAL_MS);
    assert.equal(normalizeRefreshInterval(null), MIN_REFRESH_INTERVAL_MS);
    assert.equal(normalizeRefreshInterval("5000"), MIN_REFRESH_INTERVAL_MS);
    assert.equal(normalizeRefreshInterval(5000), 5000);
});

test("parseScanStatus distinguishes incomplete, complete and unverified inventories", () => {
    assert.equal(parseScanStatus({ metadata: { properties: [{ name: "cryptobom-guard:scan_status", value: "incomplete" }] } }), "incomplete");
    assert.equal(parseScanStatus({ metadata: { properties: [{ name: "cryptobom-guard:scan_status", value: "complete" }] } }), "complete");
    assert.equal(parseScanStatus({ metadata: { properties: [] } }), "unverified");
    assert.equal(parseScanStatus({}), "unverified");
});

test("calculateRiskMetrics withholds readiness score for incomplete inventories", () => {
    const allSafe = [{ quantumStatus: "safe" }, { quantumStatus: "safe" }];
    assert.equal(calculateRiskMetrics(allSafe, { scanStatus: "complete" }).readiness, 100);
    assert.equal(calculateRiskMetrics(allSafe, { scanStatus: "unverified" }).readiness, 100);
    assert.equal(calculateRiskMetrics(allSafe, { scanStatus: "incomplete" }).readiness, null);
});

test("parseScanStatus resolves conflicting duplicate metadata conservatively", () => {
    assert.equal(
        parseScanStatus({
            metadata: {
                properties: [
                    { name: "cryptobom-guard:scan_status", value: "complete" },
                    { name: "cryptobom-guard:scan_status", value: "incomplete" }
                ]
            }
        }),
        "incomplete"
    );
    assert.equal(
        parseScanStatus({
            metadata: {
                properties: [
                    { name: "cryptobom-guard:scan_status", value: "complete" },
                    { name: "cryptobom-guard:scan_status", value: "unverified" }
                ]
            }
        }),
        "unverified"
    );
    assert.equal(
        parseScanStatus({
            metadata: {
                properties: [
                    { name: "cryptobom-guard:scan_status", value: "complete" },
                    { name: "cryptobom-guard:scan_status", value: "complete" }
                ]
            }
        }),
        "complete"
    );
});

test("createSnapshot withholds readiness for incomplete inventories", () => {
    const allSafe = [{ quantumStatus: "safe", riskScore: 10 }];
    const incompleteSnap = createSnapshot(allSafe, "2026-12-31T00:00:00Z", { scanStatus: "incomplete" });
    const completeSnap = createSnapshot(allSafe, "2026-12-31T00:00:01Z", { scanStatus: "complete" });
    assert.equal(incompleteSnap.scanStatus, "incomplete");
    assert.equal(incompleteSnap.readiness, null);
    assert.equal(completeSnap.scanStatus, "complete");
    assert.equal(completeSnap.readiness, 100);
});

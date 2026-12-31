import test from "node:test";
import assert from "node:assert/strict";

import { parseCBOM } from "../src/utils/cbomParser.js";
import { buildGraph } from "../src/utils/graphBuilder.js";
import { getNodeColor } from "../src/utils/graphColors.js";

function createAsset(id, type, details = {}) {
    return {
        type: "cryptographic-asset",
        "bom-ref": id,
        name: id,
        cryptoProperties: {
            assetType: type,
            ...details
        },
        properties: []
    };
}

function createInventory() {
    return parseCBOM({
        bomFormat: "CycloneDX",
        specVersion: "1.6",
        components: [
            createAsset("aes", "algorithm"),
            createAsset("rsa", "algorithm"),
            createAsset("signature", "algorithm"),
            createAsset("key", "related-crypto-material", {
                relatedCryptoMaterialProperties: {
                    type: "public-key",
                    algorithmRef: "rsa"
                }
            }),
            createAsset("certificate", "certificate", {
                certificateProperties: {
                    signatureAlgorithmRef: "signature",
                    subjectPublicKeyRef: "key"
                }
            }),
            createAsset("tls", "protocol", {
                protocolProperties: {
                    type: "tls",
                    version: "1.2",
                    cryptoRefArray: ["aes"]
                }
            })
        ]
    });
}

function hasLink(graph, source, target) {
    return graph.links.some(
        link =>
            link.source === `asset:${source}` &&
            link.target === `asset:${target}`
    );
}

test("certificate connects to signature algorithm", () => {
    const graph = buildGraph(createInventory());

    assert.ok(hasLink(graph, "certificate", "signature"));
});

test("certificate connects to public key", () => {
    const graph = buildGraph(createInventory());

    assert.ok(hasLink(graph, "certificate", "key"));
});

test("public key connects to its algorithm", () => {
    const graph = buildGraph(createInventory());

    assert.ok(hasLink(graph, "key", "rsa"));
});

test("protocol connects to observed algorithm", () => {
    const graph = buildGraph(createInventory());

    assert.ok(hasLink(graph, "tls", "aes"));
});

test("missing references do not create dangling links", () => {
    const graph = buildGraph([
        {
            id: "certificate",
            algorithm: "Certificate",
            signatureAlgorithmRef: "missing"
        }
    ]);

    const ids = new Set(graph.nodes.map(node => node.id));

    for (const link of graph.links) {
        assert.ok(ids.has(link.source));
        assert.ok(ids.has(link.target));
    }
});

test("self references do not create graph loops", () => {
    const graph = buildGraph([
        {
            id: "rsa",
            algorithm: "RSA",
            algorithmRef: "rsa"
        }
    ]);

    assert.ok(graph.links.every(
        link => link.source !== link.target
    ));
});

test("duplicate references do not create duplicate links", () => {
    const graph = buildGraph([
        {
            id: "tls",
            algorithm: "TLS",
            protocolCryptoRefs: ["aes", "aes"]
        },
        {
            id: "aes",
            algorithm: "AES"
        }
    ]);

    assert.equal(
        graph.links.filter(
            link =>
                link.source === "asset:tls" &&
                link.target === "asset:aes"
        ).length,
        1
    );
});

test("graph preserves quantum safety classification", () => {
    const graph = buildGraph([
        {
            id: "rsa",
            algorithm: "RSA",
            quantumStatus: "vulnerable"
        }
    ]);

    const node = graph.nodes.find(
        node => node.id === "asset:rsa"
    );

    assert.equal(node.quantumStatus, "vulnerable");
});

test("graph colors represent verified safety classifications", () => {
    const expected = {
        safe: "#22c55e",
        vulnerable: "#f59e0b",
        broken: "#ef4444",
        unknown: "#94a3b8"
    };

    for (const [status, color] of Object.entries(expected)) {
        assert.equal(
            getNodeColor({
                type: "asset",
                quantumStatus: status
            }),
            color
        );
    }
});

test("missing or invalid safety status remains gray", () => {
    for (const status of [null, undefined, "invalid"]) {
        assert.equal(
            getNodeColor({
                type: "asset",
                quantumStatus: status
            }),
            "#94a3b8"
        );
    }
});

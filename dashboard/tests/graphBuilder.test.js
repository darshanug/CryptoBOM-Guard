
import test from "node:test";
import assert from "node:assert/strict";
import { buildGraph } from "../src/utils/graphBuilder.js";

const assets = [
    {
        id: "rsa-1",
        algorithm: "RSA",
        service: "payment-service",
        library: "cryptography",
        riskScore: 85
    },
    {
        id: "md5-1",
        algorithm: "MD5",
        service: "legacy-service",
        riskScore: 95
    },
    {
        id: "aes-1",
        algorithm: "AES",
        service: "web-service",
        riskScore: 10
    }
];

test("creates seven expected nodes", () => {
    assert.equal(buildGraph(assets).nodes.length, 7);
});

test("creates four expected connections", () => {
    assert.equal(buildGraph(assets).links.length, 4);
});

test("creates three service nodes", () => {
    const graph = buildGraph(assets);
    const services = graph.nodes.filter(
        node => node.type === "service"
    );
    assert.equal(services.length, 3);
});

test("creates three cryptographic asset nodes", () => {
    const graph = buildGraph(assets);
    const cryptoAssets = graph.nodes.filter(
        node => node.type === "asset"
    );
    assert.equal(cryptoAssets.length, 3);
});

test("creates library node", () => {
    const graph = buildGraph(assets);
    const libraries = graph.nodes.filter(
        node => node.type === "library"
    );
    assert.equal(libraries.length, 1);
});

test("does not duplicate shared service nodes", () => {
    const graph = buildGraph([
        assets[0],
        {
            ...assets[1],
            service: "payment-service"
        }
    ]);

    const services = graph.nodes.filter(
        node => node.type === "service"
    );

    assert.equal(services.length, 1);
});

test("handles empty inventory", () => {
    const graph = buildGraph([]);

    assert.deepEqual(graph.nodes, []);
    assert.deepEqual(graph.links, []);
});

test("all links reference existing nodes", () => {
    const graph = buildGraph(assets);
    const ids = new Set(
        graph.nodes.map(node => node.id)
    );

    for (const link of graph.links) {
        assert.ok(ids.has(link.source));
        assert.ok(ids.has(link.target));
    }
});

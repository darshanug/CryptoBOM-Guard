
import test from "node:test";
import assert from "node:assert/strict";

import {
    createSnapshot,
    appendSnapshot
} from "../src/utils/scanHistory.js";

const timestamp = "2026-12-23T10:00:00Z";

test("calculates average risk score", () => {
    const snapshot = createSnapshot([
        { riskScore: 85 },
        { riskScore: 95 },
        { riskScore: 10 }
    ], timestamp);

    assert.equal(snapshot.averageRisk, 190 / 3);
    assert.equal(snapshot.totalAssets, 3);
    assert.equal(snapshot.scoredAssets, 3);
});

test("ignores missing risk scores", () => {
    const snapshot = createSnapshot([
        { riskScore: 80 },
        { riskScore: null }
    ], timestamp);

    assert.equal(snapshot.averageRisk, 80);
    assert.equal(snapshot.scoredAssets, 1);
});

test("ignores out of range risk scores", () => {
    const snapshot = createSnapshot([
        { riskScore: 150 },
        { riskScore: -10 },
        { riskScore: 50 }
    ], timestamp);

    assert.equal(snapshot.averageRisk, 50);
    assert.equal(snapshot.scoredAssets, 1);
});

test("preserves zero risk score", () => {
    const snapshot = createSnapshot([
        { riskScore: 0 }
    ], timestamp);

    assert.equal(snapshot.averageRisk, 0);
});

test("handles empty inventory", () => {
    const snapshot = createSnapshot([], timestamp);

    assert.equal(snapshot.averageRisk, null);
    assert.equal(snapshot.totalAssets, 0);
});

test("preserves timestamp", () => {
    const snapshot = createSnapshot([], timestamp);

    assert.equal(snapshot.timestamp, timestamp);
});

test("appends new snapshot", () => {
    const snapshot = createSnapshot([], timestamp);

    const history = appendSnapshot([], snapshot);

    assert.equal(history.length, 1);
});

test("prevents duplicate consecutive timestamps", () => {
    const snapshot = createSnapshot([], timestamp);

    const history = appendSnapshot(
        [snapshot],
        snapshot
    );

    assert.equal(history.length, 1);
});

test("limits history to fifty snapshots", () => {
    let history = [];

    for (let index = 0; index < 60; index++) {
        const snapshot = createSnapshot(
            [],
            new Date(index * 1000).toISOString()
        );

        history = appendSnapshot(history, snapshot);
    }

    assert.equal(history.length, 50);
});

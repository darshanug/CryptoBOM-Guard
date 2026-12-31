import { calculateQuantumMetrics } from "./quantumMetrics.js";

import { calculateRiskMetrics } from "./riskMetrics.js";

export function createSnapshot(assets, timestamp, options = {}) {
    const scanStatus = options?.scanStatus ?? "unverified";
    const scoredAssets = assets.filter(
        (asset) =>
            Number.isFinite(asset.riskScore) &&
            asset.riskScore >= 0 &&
            asset.riskScore <= 100
    );

    const averageRisk = scoredAssets.length > 0
        ? scoredAssets.reduce(
            (sum, asset) => sum + asset.riskScore,
            0
        ) / scoredAssets.length
        : null;

    const metrics = calculateRiskMetrics(assets, { scanStatus });

    return {
        timestamp,
        scanStatus,
        totalAssets: assets.length,
        scoredAssets: scoredAssets.length,
        averageRisk,
        readiness: metrics.readiness,
        quantumCoverage: calculateQuantumMetrics(assets).coverage,
    };
}

export function appendSnapshot(history, snapshot) {
    const previous = history[history.length - 1];

    if (previous?.timestamp === snapshot.timestamp) {
        return history;
    }

    return [...history, snapshot].slice(-50);
}

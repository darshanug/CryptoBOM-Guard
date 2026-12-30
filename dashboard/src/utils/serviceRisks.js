export function calculateServiceRisks(assets) {
    const services = new Map();

    for (const asset of assets) {
        const name = typeof asset.service === "string"
            ? asset.service.trim()
            : "";

        if (!name) continue;

        if (!services.has(name)) {
            services.set(name, {
                name,
                assetCount: 0,
                scoredCount: 0,
                unscoredCount: 0,
                highestRisk: null,
                algorithms: new Set()
            });
        }

        const entry = services.get(name);
        entry.assetCount++;

        if (asset.assetType === "algorithm" && asset.algorithm) {
            entry.algorithms.add(asset.algorithm);
        }

        const score = asset.riskScore;

        if (
            typeof score === "number" &&
            Number.isFinite(score) &&
            score >= 0 &&
            score <= 100
        ) {
            entry.scoredCount++;
            entry.highestRisk = Math.max(
                entry.highestRisk ?? 0,
                score
            );
        } else {
            entry.unscoredCount++;
        }
    }

    return [...services.values()]
        .map(service => ({
            ...service,
            algorithms: [...service.algorithms].sort()
        }))
        .sort((a, b) =>
            (b.highestRisk ?? -1) -
            (a.highestRisk ?? -1) ||
            a.name.localeCompare(b.name)
        );
}

export function calculateQuantumMetrics(assets) {
    const counts = {
        shorVulnerable: 0,
        groverImpacted: 0,
        notAssessed: 0,
        unclassified: 0
    };

    for (const asset of assets) {
        switch (asset.quantumClassification) {
            case "shor-vulnerable":
                counts.shorVulnerable++;
                break;

            case "grover-impacted":
                counts.groverImpacted++;
                break;

            case "not-assessed":
                counts.notAssessed++;
                break;

            default:
                counts.unclassified++;
        }
    }

    const total = assets.length;

    const assessed =
        counts.shorVulnerable +
        counts.groverImpacted;

    return {
        total,
        assessed,
        ...counts,
        coverage: total > 0
            ? (assessed / total) * 100
            : null
    };
}

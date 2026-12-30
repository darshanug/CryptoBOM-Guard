export function calculateQuantumMetrics(assets) {
    const counts = {
        shorVulnerable: 0,
        groverImpacted: 0,
        hybridPq: 0,
        postQuantum: 0,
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

            case "hybrid-pq":
                counts.hybridPq++;
                break;

            case "post-quantum":
                counts.postQuantum++;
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
        counts.groverImpacted +
        counts.hybridPq +
        counts.postQuantum;

    return {
        total,
        assessed,
        ...counts,
        coverage: total > 0
            ? (assessed / total) * 100
            : null
    };
}


export function calculateRiskMetrics(assets, options = {}) {
    const scanStatus = options?.scanStatus ?? "unverified";
    const counts = {
        safe: 0,
        vulnerable: 0,
        broken: 0,
        unknown: 0
    };

    assets.forEach((asset) => {
        const classification = asset.quantumStatus;

        if (
            classification === "safe" ||
            classification === "vulnerable" ||
            classification === "broken"
        ) {
            counts[classification]++;
        } else {
            counts.unknown++;
        }
    });

    const total = assets.length;
    const classified = total - counts.unknown;

    const coverage = total > 0
        ? (classified / total) * 100
        : null;

    // Never display a readiness percentage for an explicitly incomplete inventory.
    const readiness =
        scanStatus !== "incomplete" &&
        total > 0 &&
        classified === total
            ? (counts.safe / total) * 100
            : null;

    return {
        total,
        classified,
        ...counts,
        coverage,
        readiness,
        scanStatus
    };
}

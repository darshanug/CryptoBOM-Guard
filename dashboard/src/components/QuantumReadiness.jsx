import { calculateRiskMetrics } from "../utils/riskMetrics.js";
import { calculateQuantumMetrics } from "../utils/quantumMetrics.js";

function QuantumReadiness({ assets, scanStatus = "unverified" }) {
    const metrics = calculateQuantumMetrics(assets);
    const readiness = calculateRiskMetrics(assets, { scanStatus });

    const categories = [
        {
            label: "Shor-vulnerable",
            value: metrics.shorVulnerable,
            color: "#ef4444"
        },
        {
            label: "Grover-impacted",
            value: metrics.groverImpacted,
            color: "#f59e0b"
        },
        {
            label: "Hybrid PQ",
            value: metrics.hybridPq,
            color: "#38bdf8"
        },
        {
            label: "Post-quantum",
            value: metrics.postQuantum,
            color: "#22c55e"
        },
        {
            label: "Not assessed",
            value: metrics.notAssessed,
            color: "#64748b"
        },
        {
            label: "Unclassified",
            value: metrics.unclassified,
            color: "#94a3b8"
        }
    ];

    const circumference = 2 * Math.PI * 65;

    return (
        <section className="readiness-panel">
            <h2>Quantum Readiness Score</h2>

            <p>
                <strong>
                    {readiness.readiness === null
                        ? "N/A"
                        : `${readiness.readiness.toFixed(1)}%`}
                </strong>
                {" - Percentage of quantum-safe assets"}
            </p>

            <p>
                Safety classifications available:{" "}
                {readiness.classified}/{readiness.total}
            </p>

            <p className="readiness-notice">
                {scanStatus === "incomplete"
                    ? "Incomplete inventory: readiness score is withheld because one or more scanner inputs did not complete."
                    : readiness.readiness === null
                        ? "Readiness requires verified safety classifications for all asset entries."
                        : scanStatus === "unverified"
                            ? "Readiness is based on the supplied safety classifications (input scan completeness unverified)."
                            : "Readiness is based on the supplied safety classifications."}
            </p>

            <h2>Quantum Exposure Assessment</h2>

            <div className="readiness-content">
                <svg
                    viewBox="0 0 160 160"
                    className="readiness-ring"
                    role="img"
                    aria-label="Quantum exposure classification coverage"
                >
                    <circle
                        cx="80"
                        cy="80"
                        r="65"
                        fill="none"
                        stroke="#475569"
                        strokeWidth="13"
                    />

                    {categories.map((category, index) => {
                        const previous = categories
                            .slice(0, index)
                            .reduce(
                                (sum, item) => sum + item.value,
                                0
                            );

                        const length = metrics.total
                            ? category.value / metrics.total *
                              circumference
                            : 0;

                        const offset = metrics.total
                            ? previous / metrics.total *
                              circumference
                            : 0;

                        return (
                            <circle
                                key={category.label}
                                cx="80"
                                cy="80"
                                r="65"
                                fill="none"
                                stroke={category.color}
                                strokeWidth="13"
                                strokeDasharray={`${length} ${circumference}`}
                                strokeDashoffset={-offset}
                                transform="rotate(-90 80 80)"
                            />
                        );
                    })}

                    <text
                        x="80"
                        y="80"
                        textAnchor="middle"
                        fill="#e2e8f0"
                        fontSize="24"
                        fontWeight="bold"
                    >
                        {metrics.coverage === null
                            ? "N/A"
                            : `${metrics.coverage.toFixed(1)}%`}
                    </text>

                    <text
                        x="80"
                        y="100"
                        textAnchor="middle"
                        fill="#94a3b8"
                        fontSize="11"
                    >
                        Coverage
                    </text>
                </svg>

                <div className="readiness-categories">
                    {categories.map(category => (
                        <div
                            className="readiness-category"
                            key={category.label}
                        >
                            <span
                                className="status-dot"
                                style={{
                                    background: category.color
                                }}
                            />
                            <span>{category.label}</span>
                            <strong>{category.value}</strong>
                        </div>
                    ))}
                </div>
            </div>

            <p>
                Assessed asset entries:{" "}
                <strong>
                    {metrics.assessed}/{metrics.total}
                </strong>
            </p>

            <p className="readiness-notice">
                Classification coverage measures assessment
                completeness, not quantum safety.
                Exposure coverage and readiness are separate metrics.
            </p>
        </section>
    );
}

export default QuantumReadiness;

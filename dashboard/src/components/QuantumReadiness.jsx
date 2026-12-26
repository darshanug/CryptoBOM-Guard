
import { calculateRiskMetrics } from "../utils/riskMetrics.js";

function QuantumReadiness({ assets }) {
    const metrics = calculateRiskMetrics(assets);

    const categories = [
        {
            label: "Quantum Safe",
            value: metrics.safe,
            color: "#22c55e"
        },
        {
            label: "Vulnerable",
            value: metrics.vulnerable,
            color: "#f59e0b"
        },
        {
            label: "Broken",
            value: metrics.broken,
            color: "#ef4444"
        },
        {
            label: "Unclassified",
            value: metrics.unknown,
            color: "#94a3b8"
        }
    ];

    const circumference = 2 * Math.PI * 65;

    const progress =
        ((metrics.readiness ?? 0) / 100) * circumference;

    return (
        <section className="readiness-panel">
            <h2>Post-Quantum Readiness</h2>

            <div className="readiness-content">
                <svg
                    viewBox="0 0 160 160"
                    className="readiness-ring"
                    role="img"
                    aria-label="Quantum readiness score"
                >
                    <circle
                        cx="80"
                        cy="80"
                        r="65"
                        fill="none"
                        stroke="#475569"
                        strokeWidth="13"
                    />

                    <circle
                        cx="80"
                        cy="80"
                        r="65"
                        fill="none"
                        stroke="#22c55e"
                        strokeWidth="13"
                        strokeDasharray={`${progress} ${circumference}`}
                        transform="rotate(-90 80 80)"
                    />

                    <text
                        x="80"
                        y="80"
                        textAnchor="middle"
                        fill="#e2e8f0"
                        fontSize="26"
                        fontWeight="bold"
                    >
                        {metrics.readiness === null
                            ? "N/A"
                            : `${metrics.readiness.toFixed(1)}%`}
                    </text>

                    <text
                        x="80"
                        y="100"
                        textAnchor="middle"
                        fill="#94a3b8"
                        fontSize="11"
                    >
                        Readiness
                    </text>
                </svg>

                <div className="readiness-categories">
                    {categories.map((category) => (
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
                Classification coverage:{" "}
                <strong>
                    {metrics.coverage === null
                        ? "N/A"
                        : `${metrics.coverage.toFixed(1)}%`}
                </strong>
            </p>

            {metrics.unknown > 0 && (
                <p className="readiness-notice">
                    Awaiting verified risk classification data.
                    Overall readiness is unavailable until all
                    assets are classified.
                </p>
            )}

            {metrics.total === 0 && (
                <p>No cryptographic assets available.</p>
            )}
        </section>
    );
}

export default QuantumReadiness;

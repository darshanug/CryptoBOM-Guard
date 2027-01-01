
import { summarizeRemediationProgress } from "../utils/remediationLifecycle";

function RemediationPanel({ assets, lifecycleRecords = [], currentScanStatus = "unverified" }) {
    const prioritizedAssets = [...assets].sort((a, b) => {
        if (a.riskScore === null && b.riskScore === null) {
            return 0;
        }

        if (a.riskScore === null) return 1;
        if (b.riskScore === null) return -1;

        return b.riskScore - a.riskScore;
    });

    const availableRecommendations = assets.filter(
        (asset) => asset.recommendation
    ).length;

    const recommendationCoverage = assets.length > 0
        ? availableRecommendations / assets.length * 100
        : null;

    const lifecycle = summarizeRemediationProgress({
        baselineFindingIds: assets.map((a) => a.id).filter(Boolean),
        lifecycleRecords,
        currentScanStatus
    });

    return (
        <section className="remediation-panel">
            <h2>Remediation Recommendations</h2>

            <p className="remediation-description">
                Cryptographic assets prioritized by
                available risk scores.
            </p>

            <p className="remediation-description">
                Recommendations available:{" "}
                {availableRecommendations} of {assets.length}
            </p>

            <p className="remediation-description">
                Recommendation coverage: {
                    recommendationCoverage === null
                        ? "N/A"
                        : recommendationCoverage.toFixed(1) + "%"
                }
            </p>

            {recommendationCoverage !== null && (
                <progress
                    max={100}
                    value={recommendationCoverage}
                    aria-label="Recommendation coverage"
                />
            )}

            <p className="remediation-description">
                Recommendation availability does not establish
                that a fix has been applied or verified.
            </p>

            <p className="remediation-description">
                Verified remediation (rescan_verified):{" "}
                {lifecycle.verifiedCount} of {lifecycle.totalBaseline}
                {lifecycle.verifiedPercent !== null
                    ? ` (${lifecycle.verifiedPercent.toFixed(1)}%)`
                    : ""}
            </p>

            <div className="remediation-grid">
                {prioritizedAssets.map((asset) => (
                    <article
                        className="remediation-card"
                        key={asset.id}
                    >
                        <div className="remediation-header">
                            <h3>{asset.algorithm}</h3>

                            <span className="remediation-score">
                                Risk:{" "}
                                {asset.riskScore === null
                                    ? "N/A"
                                    : `${asset.riskScore}/100`}
                            </span>
                        </div>

                        <p>
                            Service: {asset.service ?? "Unknown"}
                        </p>

                        <p>
                            Location:{" "}
                            {asset.file ?? asset.host ?? "N/A"}
                            {asset.line !== null
                                ? `:${asset.line}`
                                : ""}
                        </p>

                        <p>
                            Evidence: {asset.evidence ?? "N/A"}
                        </p>

                        <div className="recommendation">
                            <strong>Recommended Action</strong>

                            <p>
                                {asset.recommendation ??
                                    "Awaiting verified remediation recommendation."}
                            </p>
                        </div>

                        <span className="recommendation-status">
                            {asset.recommendation
                                ? "Recommendation available"
                                : "Recommendation unavailable"}
                        </span>
                    </article>
                ))}
            </div>

            {assets.length === 0 && (
                <p>No cryptographic assets available.</p>
            )}
        </section>
    );
}

export default RemediationPanel;

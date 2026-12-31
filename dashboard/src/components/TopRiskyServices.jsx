import { calculateServiceRisks } from "../utils/serviceRisks.js";

export default function TopRiskyServices({ assets }) {
    const services = calculateServiceRisks(assets);

    const unmapped = assets.filter(
        asset => !asset.service?.trim()
    ).length;

    return (
        <section className="remediation-panel">
            <h2>Top Risky Services</h2>

            <p>Ranked by highest assessed asset risk.</p>
            <p>Assets without service mapping: {unmapped}</p>

            {services.length === 0 && (
                <p>No verified service mapping available.</p>
            )}

            <div className="remediation-grid">
                {services.slice(0, 5).map(service => (
                    <article
                        className="remediation-card"
                        key={service.name}
                    >
                        <h3>{service.name}</h3>

                        <p>
                            Highest assessed risk: {
                                service.highestRisk ?? "N/A"
                            }
                            {service.riskLevel ? ` (${service.riskLevel})` : ""}
                        </p>

                        {service.driverReason && (
                            <p className="risk-reason">
                                {service.driverReason}
                            </p>
                        )}

                        {service.highestRisk !== null && (
                            <progress
                                max={100}
                                value={service.highestRisk}
                                aria-label={service.name + " risk"}
                            />
                        )}

                        <p>
                            Assets: {service.assetCount}
                            {" | "}
                            Scored: {service.scoredCount}
                            {" | "}
                            Unscored: {service.unscoredCount}
                        </p>

                        <p>{service.algorithms.join(", ")}</p>
                    </article>
                ))}
            </div>
        </section>
    );
}

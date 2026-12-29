
import { useState } from "react";
import AssetEvidence from "./AssetEvidence.jsx";

function RiskInventory({ assets }) {
    const [search, setSearch] = useState("");
    const [source, setSource] = useState("all");
    const [severity, setSeverity] = useState("all");
    const [sortBy, setSortBy] = useState("default");

    const filteredAssets = assets.filter((asset) => {
        const searchableText = [
            asset.algorithm,
            asset.service,
            asset.library,
            asset.file,
            asset.host,
            asset.repository,
            asset.protocol,
            asset.cipherSuite,
            asset.keyExchange,
            asset.matchedSignature,
            asset.certificateIssuer,
            asset.riskLevel,
            asset.quantumClassification,
            asset.riskMethodology,
            asset.evidence
        ]
            .filter(Boolean)
            .join(" ")
            .toLowerCase();

        const matchesSearch = searchableText.includes(
            search.toLowerCase().trim()
        );

        const matchesSource =
            source === "all" || asset.source === source;

        const matchesSeverity =
            severity === "all" || asset.severity === severity;

        return (
            matchesSearch &&
            matchesSource &&
            matchesSeverity
        );
    });

    const sortedAssets = [...filteredAssets].sort((a, b) => {
        if (sortBy === "default") return 0;

        if (a.riskScore === null && b.riskScore === null) {
            return 0;
        }

        if (a.riskScore === null) return 1;
        if (b.riskScore === null) return -1;

        if (sortBy === "high") {
            return b.riskScore - a.riskScore;
        }

        return a.riskScore - b.riskScore;
    });

    function resetFilters() {
        setSearch("");
        setSource("all");
        setSeverity("all");
        setSortBy("default");
    }

    return (
        <section className="inventory">
            <h2>Cryptographic Asset Inventory</h2>

            <div className="inventory-controls">
                <input
                    type="search"
                    aria-label="Search assets"
                    placeholder="Search algorithm, quantum classification, evidence..."
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                />

                <select
                    aria-label="Filter by source"
                    value={source}
                    onChange={(e) => setSource(e.target.value)}
                >
                    <option value="all">All Sources</option>
                    <option value="static">Static</option>
                    <option value="binary">Binary</option>
                    <option value="tls">TLS</option>
                </select>

                <select
                    aria-label="Filter by severity"
                    value={severity}
                    onChange={(e) => setSeverity(e.target.value)}
                >
                    <option value="all">All Severities</option>
                    <option value="critical">Critical</option>
                    <option value="high">High</option>
                    <option value="medium">Medium</option>
                    <option value="low">Low</option>
                    <option value="info">Info</option>
                    <option value="unknown">Unknown</option>
                </select>

                <select
                    aria-label="Sort by risk score"
                    value={sortBy}
                    onChange={(e) => setSortBy(e.target.value)}
                >
                    <option value="default">Default Order</option>
                    <option value="high">Highest Risk First</option>
                    <option value="low">Lowest Risk First</option>
                </select>

                <button onClick={resetFilters}>
                    Reset Filters
                </button>
            </div>

            <p className="result-count">
                Showing {sortedAssets.length} of {assets.length} assets
            </p>

            <div className="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Algorithm</th>
                            <th>Service</th>
                            <th>Source</th>
                            <th>Key Size</th>
                            <th>Severity</th>
                            <th>Risk Score</th>
                            <th>Location</th>
                            <th>Evidence</th>
                        </tr>
                    </thead>

                    <tbody>
                        {sortedAssets.map((asset) => (
                            <tr key={asset.id}>
                                <td>{asset.algorithm}</td>
                                <td>{asset.service ?? "N/A"}</td>
                                <td>{asset.source ?? "N/A"}</td>
                                <td>{asset.keySize ?? "N/A"}</td>
                                <td>{asset.severity}</td>
                                <td>
                                    {asset.riskScore ?? "N/A"}
                                    {asset.riskLevel && (
                                        <div>
                                            <small>{asset.riskLevel}</small>
                                        </div>
                                    )}
                                </td>
                                <td>
                                    {asset.file ?? asset.host ?? "N/A"}
                                    {asset.line !== null
                                        ? `:${asset.line}`
                                        : ""}
                                </td>
                                <td>
                                    {asset.evidence ?? "N/A"}
                                    <AssetEvidence asset={asset} />
                                </td>
                            </tr>
                        ))}
                    </tbody>
                </table>

                {sortedAssets.length === 0 && (
                    <p>No matching cryptographic assets found.</p>
                )}
            </div>
        </section>
    );
}

export default RiskInventory;

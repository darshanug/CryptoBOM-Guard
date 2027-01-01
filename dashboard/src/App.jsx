
import { useCBOM } from "./hooks/useCBOM.js";
import DependencyGraph from "./components/DependencyGraph.jsx";
import RiskInventory from "./components/RiskInventory.jsx";
import QuantumReadiness from "./components/QuantumReadiness.jsx";
import RemediationPanel from "./components/RemediationPanel.jsx";
import "./App.css";
import ScannerObservations from "./components/ScannerObservations.jsx";
import RiskTrend from "./components/RiskTrend.jsx";
import TopRiskyServices from "./components/TopRiskyServices.jsx";

function App() {
    const {
        assets,
        nativeCbom,
        lifecycleRecords,
        findingCount,
        scanStatus,
        observations,
        loading,
        error,
        lastUpdated,
        history
    } = useCBOM(5000);

    const scoredAssets = assets.filter(
        (asset) => asset.riskScore !== null
    );

    const averageRisk = scoredAssets.length
        ? (
            scoredAssets.reduce(
                (total, asset) => total + asset.riskScore,
                0
            ) / scoredAssets.length
        ).toFixed(1)
        : "N/A";

    const metrics = [
        {
            label: "Unique Scanner Findings",
            value: findingCount ?? "N/A"
        },
        {
            label: "Scanner Observations",
            value: observations.length
        },
        {
            label: "Crypto Asset Entries",
            value: assets.length
        },
        {
            label: "Average Risk Score",
            value: averageRisk
        },
        {
            label: "Scored Assets",
            value: scoredAssets.length
        },
        {
            label: "Unscored Assets",
            value: assets.length - scoredAssets.length
        }
    ];

    if (loading) {
        return <p>Loading CBOM data...</p>;
    }

    if (error && !lastUpdated) {
        return (
            <p className="error">
                Error: {error}. Retrying automatically...
            </p>
        );
    }

    return (
        <main className="dashboard">

            <header className="dashboard-header">
                <h1>CryptoBOM-Guard</h1>

                <p>
                    Cryptographic Inventory & Governance
                </p>

                <span className="data-label">
                    Loaded CBOM Snapshot
                </span>

                <div className="refresh-status">
                    <span className={
                        error
                            ? "refresh-dot refresh-error"
                            : "refresh-dot"
                    } />

                    <span>
                        {error
                            ? "Refresh failed"
                            : "Auto-refresh enabled (5s)"}
                    </span>

                    <span>
                        Last data change:{" "}
                        {lastUpdated
                            ? lastUpdated.toLocaleTimeString()
                            : "N/A"}
                    </span>
                </div>
            </header>

            {error && (
                <p className="refresh-warning">
                    Refresh failed: {error}.
                    Showing last successfully loaded data.
                </p>
            )}

            <section className="summary-grid">
                {metrics.map((metric) => (
                    <div
                        className="summary-card"
                        key={metric.label}
                    >
                        <h3>{metric.label}</h3>
                        <h2>{metric.value}</h2>
                    </div>
                ))}
            </section>

            {scanStatus === "incomplete" && (
                <p className="refresh-warning" role="alert">
                    Incomplete inventory: one or more scanner inputs did not
                    complete. Quantum Readiness Score is withheld.
                </p>
            )}

            <QuantumReadiness assets={assets} scanStatus={scanStatus} />
            <RiskTrend history={history} />

            <DependencyGraph assets={assets} nativeCbom={nativeCbom} />

            <TopRiskyServices assets={assets} />
            <RiskInventory assets={assets} />
            <ScannerObservations observations={observations} />
            <RemediationPanel
                assets={assets}
                lifecycleRecords={lifecycleRecords}
                currentScanStatus={scanStatus}
            />

            <footer>
                CryptoBOM-Guard | CycloneDX 1.6
            </footer>

        </main>
    );
}

export default App;

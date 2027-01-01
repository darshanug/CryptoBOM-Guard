import { useState } from "react";

function ScannerObservations({ observations }) {
    const [search, setSearch] = useState("");
    const [severity, setSeverity] = useState("all");

    const filtered = observations.filter((item) => {
        const searchable = [
            item.algorithm,
            item.category,
            item.file,
            item.host,
            item.library,
            item.evidence,
            item.ruleId
        ].filter(Boolean).join(" ").toLowerCase();

        return (
            searchable.includes(search.trim().toLowerCase()) &&
            (severity === "all" || item.severity === severity)
        );
    });

    return (
        <section className="inventory">
            <h2>Scanner Observations</h2>

            <p>
                Configuration findings, library imports and
                scanner rule evidence. These are not counted
                as cryptographic asset entries.
            </p>

            <div className="inventory-controls">
                <input
                    type="search"
                    aria-label="Search observations"
                    placeholder="Search observations..."
                    value={search}
                    onChange={(e) => setSearch(e.target.value)}
                />

                <select
                    aria-label="Observation severity"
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

                <button onClick={() => {
                    setSearch("");
                    setSeverity("all");
                }}>
                    Reset Filters
                </button>
            </div>

            <p className="result-count">
                Showing {filtered.length} of {observations.length}
                {" "}observations
            </p>

            <div className="table-wrapper">
                <table>
                    <thead>
                        <tr>
                            <th>Observation</th>
                            <th>Source</th>
                            <th>Category</th>
                            <th>Severity</th>
                            <th>Key Size</th>
                            <th>Location</th>
                            <th>Evidence</th>
                        </tr>
                    </thead>

                    <tbody>
                        {filtered.map((item) => (
                            <tr key={item.id}>
                                <td>{item.algorithm}</td>
                                <td>{item.source}</td>
                                <td>{item.category}</td>
                                <td>{item.severity}</td>
                                <td>{item.keySize ?? "N/A"}</td>
                                <td>
                                    {item.file ?? item.host ?? "N/A"}
                                    {item.line !== null
                                        ? `:${item.line}`
                                        : ""}
                                </td>
                                <td>{item.evidence ?? "N/A"}</td>
                            </tr>
                        ))}
                    </tbody>
                </table>
            </div>

            {filtered.length === 0 && (
                <p>No matching observations found.</p>
            )}
        </section>
    );
}

export default ScannerObservations;

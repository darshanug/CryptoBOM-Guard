
import { useState } from "react";
import * as d3 from "d3";

function RiskTrend({ history }) {
    const [metric, setMetric] = useState("averageRisk");

    const width = 800;
    const height = 280;

    const margin = {
        top: 25,
        right: 30,
        bottom: 45,
        left: 50
    };

    const x = d3.scaleLinear()
        .domain([0, Math.max(history.length - 1, 1)])
        .range([margin.left, width - margin.right]);

    const y = d3.scaleLinear()
        .domain([0, 100])
        .range([height - margin.bottom, margin.top]);

    const line = d3.line()
        .defined((item) => Number.isFinite(item[metric]))
        .x((item, index) => x(index))
        .y((item) => y(item[metric]));

    const validPoints = history.filter(
        (item) => Number.isFinite(item[metric])
    );

    const latest = history[history.length - 1];

    const ticks = [0, 25, 50, 75, 100];

    return (
        <section className="trend-panel">
            <div className="trend-header">
                <h2>Historical Risk and Readiness Trend</h2>

                <select
                    value={metric}
                    onChange={(event) =>
                        setMetric(event.target.value)
                    }
                >
                    <option value="averageRisk">
                        Average Risk Score
                    </option>

                    <option value="readiness">
                        Quantum Readiness Score
                    </option>

                    <option value="quantumCoverage">
                        Quantum Assessment Coverage
                    </option>
                </select>
            </div>

            <p className="trend-description">
                Session snapshots from successfully loaded
                CBOM updates.
            </p>

            <div className="trend-summary">
                <span>Snapshots: {history.length}</span>

                <span>
                    Latest value:{" "}
                    {Number.isFinite(latest?.[metric])
                        ? latest[metric].toFixed(1) +
                            (metric !== "averageRisk" ? "%" : "")
                        : "N/A"}
                </span>
            </div>

            {validPoints.length === 0 ? (
                <p>No verified values available for this metric.</p>
            ) : (
                <svg
                    viewBox={`0 0 ${width} ${height}`}
                    className="trend-chart"
                    role="img"
                    aria-label="Historical security trend"
                >
                    {ticks.map((tick) => (
                        <g key={tick}>
                            <line
                                x1={margin.left}
                                x2={width - margin.right}
                                y1={y(tick)}
                                y2={y(tick)}
                                stroke="#334155"
                                strokeDasharray="4 4"
                            />

                            <text
                                x={margin.left - 10}
                                y={y(tick) + 4}
                                textAnchor="end"
                                fill="#94a3b8"
                                fontSize="12"
                            >
                                {tick}
                            </text>
                        </g>
                    ))}

                    <path
                        d={line(history) ?? ""}
                        fill="none"
                        stroke="#38bdf8"
                        strokeWidth="3"
                    />

                    {history.map((item, index) => (
                        Number.isFinite(item[metric]) && (
                            <circle
                                key={item.timestamp}
                                cx={x(index)}
                                cy={y(item[metric])}
                                r="5"
                                fill="#38bdf8"
                            >
                                <title>
                                    {new Date(
                                        item.timestamp
                                    ).toLocaleString()}
                                    {" | "}
                                    {item[metric].toFixed(1)}
                                </title>
                            </circle>
                        )
                    ))}

                    {history.map((item, index) => (
                        (
                            index === 0 ||
                            index === history.length - 1 ||
                            index % Math.ceil(
                                history.length / 6
                            ) === 0
                        ) && (
                            <text
                                key={item.timestamp}
                                x={x(index)}
                                y={height - 15}
                                textAnchor="middle"
                                fill="#94a3b8"
                                fontSize="11"
                            >
                                {index + 1}
                            </text>
                        )
                    ))}
                </svg>
            )}

            {history.length < 2 && (
                <p className="trend-description">
                    At least two CBOM snapshots are needed
                    to establish a trend.
                </p>
            )}
        </section>
    );
}

export default RiskTrend;

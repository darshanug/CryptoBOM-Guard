
import { useEffect, useRef } from "react";
import * as d3 from "d3";
import { buildGraph } from "../utils/graphBuilder.js";
import { getNodeColor } from "../utils/graphColors.js";

function DependencyGraph({ assets, nativeCbom = null }) {
    const svgRef = useRef(null);

    useEffect(() => {
        const width = 1000;
        const height = 650;

        const { nodes, links } = buildGraph(assets, nativeCbom);

        const svg = d3.select(svgRef.current);

        svg.selectAll("*").remove();

        svg.attr(
            "viewBox",
            `0 0 ${width} ${height}`
        );

        const container = svg.append("g");

        const zoom = d3.zoom()
                .scaleExtent([0.3, 4])
                .on("zoom", (event) => {
                    container.attr(
                        "transform",
                        event.transform
                    );
                });

        svg.call(zoom);
        svg.call(zoom.transform, d3.zoomIdentity);

        const simulation = d3.forceSimulation(nodes)
            .force(
                "link",
                d3.forceLink(links)
                    .id((node) => node.id)
                    .distance(95)
            )
            .force(
                "charge",
                d3.forceManyBody().strength(-180)
            )
            .force(
                "center",
                d3.forceCenter(width / 2, height / 2)
            )
            .force(
                "x",
                d3.forceX(width / 2).strength(0.08)
            )
            .force(
                "y",
                d3.forceY(height / 2).strength(0.08)
            )
            .force(
                "collision",
                d3.forceCollide().radius(32)
            );

        const link = container.append("g")
            .selectAll("line")
            .data(links)
            .join("line")
            .attr("stroke", "#64748b")
            .attr("stroke-width", 1.5);

        const node = container.append("g")
            .selectAll("circle")
            .data(nodes)
            .join("circle")
            .attr("r", (d) =>
                d.type === "service" ? 19 : 14
            )
            .attr("fill", getNodeColor)
            .attr("stroke", "#e2e8f0")
            .attr("stroke-width", 1.5)
            .style("cursor", "grab");

        node.append("title")
            .text((d) => {
                const details = [
                    d.label,
                    `Type: ${d.type}`
                ];

                if (d.type === "asset") {
                    details.push(
                        `Asset type: ${d.assetType ?? "unknown"}`,
                        `Quantum safety: ${d.quantumStatus ?? "unknown"}`,
                        `Risk: ${d.riskScore ?? "N/A"}`,
                        `Severity: ${d.severity ?? "unknown"}`,
                        `Evidence: ${d.evidence ?? "N/A"}`
                    );
                }

                return details.join("\n");
            });

        const labels = container.append("g")
            .selectAll("text")
            .data(nodes)
            .join("text")
            .text((d) =>
                d.label.length > 30
                    ? d.label.slice(0, 27) + "..."
                    : d.label
            )
            .attr("fill", "#e2e8f0")
            .attr("font-size", 11)
            .attr("text-anchor", "middle")
            .attr("pointer-events", "none");

        node.call(
            d3.drag()
                .on("start", (event, d) => {
                    if (!event.active) {
                        simulation.alphaTarget(0.3).restart();
                    }

                    d.fx = d.x;
                    d.fy = d.y;
                })
                .on("drag", (event, d) => {
                    d.fx = event.x;
                    d.fy = event.y;
                })
                .on("end", (event, d) => {
                    if (!event.active) {
                        simulation.alphaTarget(0);
                    }

                    d.fx = null;
                    d.fy = null;
                })
        );

        simulation.on("tick", () => {
            link
                .attr("x1", (d) => d.source.x)
                .attr("y1", (d) => d.source.y)
                .attr("x2", (d) => d.target.x)
                .attr("y2", (d) => d.target.y);

            node
                .attr("cx", (d) => d.x)
                .attr("cy", (d) => d.y);

            labels
                .attr("x", (d) => d.x)
                .attr("y", (d) => d.y + 29);
        });

        simulation.on("end.fit", () => {
            if (!nodes.length) return;

            const bounds = container.node().getBBox();

            if (!bounds.width || !bounds.height) return;

            const scale = Math.max(
                0.3,
                Math.min(
                    1.5,
                    0.9 * Math.min(
                        width / bounds.width,
                        height / bounds.height
                    )
                )
            );

            const transform = d3.zoomIdentity
                .translate(
                    width / 2 -
                        scale * (bounds.x + bounds.width / 2),
                    height / 2 -
                        scale * (bounds.y + bounds.height / 2)
                )
                .scale(scale);

            svg.call(zoom.transform, transform);
            simulation.on("end.fit", null);
        });

        return () => {
            simulation.stop();
            svg.on(".zoom", null);
            svg.selectAll("*").remove();
        };

    }, [assets, nativeCbom]);

    return (
        <section className="graph-panel">
            <h2>Cryptographic Dependency Graph</h2>

            <p className="graph-description">
                Drag nodes, scroll to zoom, and hover
                over assets to inspect details.
            </p>

            <div className="graph-legend">
                {[
                    ["#3b82f6", "Service / observed location"],
                    ["#a855f7", "Library"],
                    ["#22c55e", "Quantum-safe"],
                    ["#f59e0b", "Quantum-vulnerable"],
                    ["#ef4444", "Broken"],
                    ["#94a3b8", "Unknown"]
                ].map(([color, label]) => (
                    <span key={label}>
                        <span style={{ color }}>{"\u25CF "}</span>
                        {label}
                    </span>
                ))}
            </div>

            <svg
                ref={svgRef}
                className="dependency-graph"
                role="img"
                aria-label="Cryptographic dependency graph"
            />
        </section>
    );
}

export default DependencyGraph;

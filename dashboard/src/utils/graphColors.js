export function getNodeColor(node) {
    if (node.type === "service") {
        return "#3b82f6";
    }

    if (node.type === "library") {
        return "#a855f7";
    }

    switch (node.quantumStatus) {
        case "safe":
            return "#22c55e";

        case "vulnerable":
            return "#f59e0b";

        case "broken":
            return "#ef4444";

        default:
            return "#94a3b8";
    }
}

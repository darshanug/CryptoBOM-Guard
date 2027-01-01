export function buildGraph(assets, nativeCbom = null) {
    const nodes = new Map();
    const links = [];
    const linkIds = new Set();

    function addNode(id, label, type, extra = {}) {
        if (!nodes.has(id)) {
            nodes.set(id, {
                id,
                label,
                type,
                ...extra
            });
        }
    }

    function addLink(source, target, origin = "inferred") {
        const id = JSON.stringify([source, target]);

        if (!linkIds.has(id)) {
            linkIds.add(id);
            links.push({ source, target, origin });
        }
    }

    const hasNativeDeps =
        nativeCbom &&
        Array.isArray(nativeCbom.components) &&
        Array.isArray(nativeCbom.dependencies) &&
        nativeCbom.dependencies.length > 0;

    if (hasNativeDeps) {
        const refToNodeId = new Map();
        const assetById = new Map(
            assets.filter(a => a.id).map(a => [a.id, a])
        );

        for (const comp of nativeCbom.components) {
            if (!comp || typeof comp["bom-ref"] !== "string" || !comp["bom-ref"].trim()) {
                continue;
            }
            const ref = comp["bom-ref"].trim();
            if (comp.type === "cryptographic-asset") {
                const a = assetById.get(ref);
                const nodeId = `asset:${ref}`;
                refToNodeId.set(ref, nodeId);
                addNode(nodeId, a?.algorithm ?? comp.name ?? "Unknown", "asset", {
                    quantumStatus: a?.quantumStatus ?? null,
                    riskScore: a?.riskScore ?? null,
                    severity: a?.severity ?? null,
                    assetType: a?.assetType ?? comp.cryptoProperties?.assetType ?? null,
                    evidence: a?.evidence ?? null,
                    origin: "native"
                });
            } else if (comp.type === "application") {
                const nodeId = `native:${ref}`;
                refToNodeId.set(ref, nodeId);
                addNode(nodeId, comp.name ?? ref, "service", {
                    origin: "native"
                });
            } else if (comp.type === "library") {
                const nodeId = `native:${ref}`;
                refToNodeId.set(ref, nodeId);
                addNode(nodeId, comp.name ?? ref, "library", {
                    origin: "native"
                });
            }
        }

        for (const dep of nativeCbom.dependencies) {
            if (!dep || typeof dep.ref !== "string" || !Array.isArray(dep.dependsOn)) {
                continue;
            }
            const srcNode = refToNodeId.get(dep.ref.trim());
            if (!srcNode) continue;
            for (const targetRef of dep.dependsOn) {
                if (typeof targetRef !== "string") continue;
                const dstNode = refToNodeId.get(targetRef.trim());
                if (dstNode && srcNode !== dstNode) {
                    addLink(srcNode, dstNode, "native");
                }
            }
        }

        return {
            nodes: Array.from(nodes.values()),
            links
        };
    }

    // Legacy fallback: infer service/library nodes from asset properties.
    assets.forEach((asset, index) => {
        const service =
            asset.service ??
            asset.repository ??
            asset.host ??
            asset.file ??
            "Unknown Service";

        // Scope same-name services by repository so distinct repos never collide.
        const serviceKey =
            asset.service && asset.repository
                ? `${asset.repository}::${service}`
                : service;
        const serviceId = `service:${serviceKey}`;
        const assetId = `asset:${asset.id ?? index}`;

        addNode(serviceId, service, "service", {
            repository: asset.repository ?? null,
            origin: "inferred"
        });

        addNode(
            assetId,
            asset.algorithm,
            "asset",
            {
                quantumStatus: asset.quantumStatus,
                riskScore: asset.riskScore,
                severity: asset.severity,
                assetType: asset.assetType,
                evidence: asset.evidence,
                origin: "inferred"
            }
        );

        addLink(serviceId, assetId, "inferred");

        if (asset.library) {
            const libraryId = `library:${asset.library}`;

            addNode(
                libraryId,
                asset.library,
                "library",
                { origin: "inferred" }
            );

            addLink(assetId, libraryId, "inferred");
        }
    });

    assets.forEach((asset, index) => {
        const source = `asset:${asset.id ?? index}`;

        const references = [
            asset.signatureAlgorithmRef,
            asset.subjectPublicKeyRef,
            asset.algorithmRef,
            ...(asset.protocolCryptoRefs ?? [])
        ];

        references.forEach(ref => {
            if (typeof ref !== "string" || !ref.trim()) {
                return;
            }

            const target = `asset:${ref}`;

            if (
                source !== target &&
                nodes.has(source) &&
                nodes.has(target)
            ) {
                addLink(source, target, "native");
            }
        });
    });

    return {
        nodes: Array.from(nodes.values()),
        links
    };
}

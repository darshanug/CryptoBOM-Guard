
export function buildGraph(assets) {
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

    function addLink(source, target) {
        const id = JSON.stringify([source, target]);

        if (!linkIds.has(id)) {
            linkIds.add(id);
            links.push({ source, target });
        }
    }

    assets.forEach((asset, index) => {
        const service =
            asset.service ??
            asset.repository ??
            asset.host ??
            asset.file ??
            "Unknown Service";

        const serviceId = `service:${service}`;
        const assetId = `asset:${asset.id ?? index}`;

        addNode(serviceId, service, "service");

        addNode(
            assetId,
            asset.algorithm,
            "asset",
            {
                quantumStatus: asset.quantumStatus,
                riskScore: asset.riskScore,
                severity: asset.severity,
                assetType: asset.assetType,
                evidence: asset.evidence
            }
        );

        addLink(serviceId, assetId);

        if (asset.library) {
            const libraryId = `library:${asset.library}`;

            addNode(
                libraryId,
                asset.library,
                "library"
            );

            addLink(assetId, libraryId);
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
                addLink(source, target);
            }
        });
    });

    return {
        nodes: Array.from(nodes.values()),
        links
    };
}


import { useEffect, useState } from "react";
import { parseCBOM, parseScanStatus } from "../utils/cbomParser.js";
import { parseFindingCount } from "../utils/findingCount.js";
import { parseObservations } from "../utils/observationParser.js";
import {
    createSnapshot,
    appendSnapshot
} from "../utils/scanHistory.js";
import { parseRemediationLifecycle } from "../utils/remediationLifecycle.js";

export const MAX_CBOM_BYTES = 10 * 1024 * 1024;
export const MIN_REFRESH_INTERVAL_MS = 1000;

export function normalizeRefreshInterval(refreshInterval) {
    return typeof refreshInterval === "number" &&
        Number.isFinite(refreshInterval) &&
        refreshInterval >= MIN_REFRESH_INTERVAL_MS
        ? refreshInterval
        : MIN_REFRESH_INTERVAL_MS;
}

export async function readResponseTextBounded(
    response,
    maxBytes = MAX_CBOM_BYTES
) {
    const contentLengthHeader = response.headers?.get?.("content-length");
    const declaredLength = contentLengthHeader ? Number(contentLengthHeader) : null;
    if (Number.isFinite(declaredLength) && declaredLength > maxBytes) {
        if (typeof response.body?.cancel === "function") {
            await response.body.cancel();
        }
        throw new Error("CBOM response exceeds maximum allowed size");
    }

    if (typeof response.body?.getReader === "function") {
        const reader = response.body.getReader();
        const decoder = new TextDecoder("utf-8", { fatal: false });
        let totalBytes = 0;
        let text = "";

        try {
            while (true) {
                const { done, value } = await reader.read();
                if (done) {
                    break;
                }
                if (!value) {
                    continue;
                }
                totalBytes += value.byteLength;
                if (totalBytes > maxBytes) {
                    await reader.cancel();
                    throw new Error("CBOM response exceeds maximum allowed size");
                }
                text += decoder.decode(value, { stream: true });
            }
            text += decoder.decode();
            return text;
        } finally {
            reader.releaseLock?.();
        }
    }

    const content = await response.text();
    if (new TextEncoder().encode(content).byteLength > maxBytes) {
        throw new Error("CBOM response exceeds maximum allowed size");
    }
    return content;
}

export function useCBOM(refreshInterval = 5000) {
    const safeInterval = normalizeRefreshInterval(refreshInterval);
    const [assets, setAssets] = useState([]);
    const [nativeCbom, setNativeCbom] = useState(null);
    const [lifecycleRecords, setLifecycleRecords] = useState([]);
    const [findingCount, setFindingCount] = useState(null);
    const [scanStatus, setScanStatus] = useState("unverified");
    const [observations, setObservations] = useState([]);
    const [loading, setLoading] = useState(true);
    const [error, setError] = useState(null);
    const [lastUpdated, setLastUpdated] = useState(null);
    const [history, setHistory] = useState([]);

    useEffect(() => {
        let active = true;
        let timer;
        let previousContent = null;

        const controller = new AbortController();

        async function loadCBOM() {
            try {
                const response = await fetch(
                    `${import.meta.env.BASE_URL}cbom.json`,
                    {
                        cache: "no-store",
                        signal: controller.signal
                    }
                );

                if (!response.ok) {
                    throw new Error("Unable to load CBOM data");
                }

                const content = await readResponseTextBounded(
                    response,
                    MAX_CBOM_BYTES
                );

                if (!active) return;

                if (content !== previousContent) {
                    const data = JSON.parse(content);
                    const parsedAssets = parseCBOM(data);
                    const parsedObservations = parseObservations(data);
                    const parsedFindingCount = parseFindingCount(data);
                    const parsedScanStatus = parseScanStatus(data);
                    const parsedLifecycle = parseRemediationLifecycle(data);

                    const now = new Date();

setAssets(parsedAssets);
                    setNativeCbom(data);
                    setLifecycleRecords(parsedLifecycle);
                    setObservations(parsedObservations);
                    setFindingCount(parsedFindingCount);
                    setScanStatus(parsedScanStatus);
setLastUpdated(now);

const snapshot = createSnapshot(
    parsedAssets,
    now.toISOString(),
    { scanStatus: parsedScanStatus }
);

setHistory((previous) =>
    appendSnapshot(previous, snapshot)
);

                    previousContent = content;
                }

                setError(null);

            } catch (err) {
                if (active && err.name !== "AbortError") {
                    setError(err.message);
                }

            } finally {
                if (active) {
                    setLoading(false);

                    timer = setTimeout(
                        loadCBOM,
                        safeInterval
                    );
                }
            }
        }

        loadCBOM();

        return () => {
            active = false;
            clearTimeout(timer);
            controller.abort();
        };

    }, [safeInterval]);

    return {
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
    };
}

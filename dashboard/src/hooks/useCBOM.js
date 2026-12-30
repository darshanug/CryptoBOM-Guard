
import { useEffect, useState } from "react";
import { parseCBOM } from "../utils/cbomParser.js";
import { parseFindingCount } from "../utils/findingCount.js";
import { parseObservations } from "../utils/observationParser.js";
import {
    createSnapshot,
    appendSnapshot
} from "../utils/scanHistory.js";

export function useCBOM(refreshInterval = 5000) {
    const [assets, setAssets] = useState([]);
    const [findingCount, setFindingCount] = useState(null);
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

                const content = await response.text();

                if (!active) return;

                if (content !== previousContent) {
                    const data = JSON.parse(content);
                    const parsedAssets = parseCBOM(data);
                    const parsedObservations = parseObservations(data);
                    const parsedFindingCount = parseFindingCount(data);

                    const now = new Date();

setAssets(parsedAssets);
                    setObservations(parsedObservations);
                    setFindingCount(parsedFindingCount);
setLastUpdated(now);

const snapshot = createSnapshot(
    parsedAssets,
    now.toISOString()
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
                        refreshInterval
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

    }, [refreshInterval]);

    return {
        assets,
        findingCount,
        observations,
        loading,
        error,
        lastUpdated,
        history
    };
}

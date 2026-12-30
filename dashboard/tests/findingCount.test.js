import test from "node:test";
import assert from "node:assert/strict";

import { parseFindingCount } from "../src/utils/findingCount.js";

function createCBOM(value) {
    return {
        metadata: {
            properties: [
                {
                    name: "cryptobom-guard:finding_count",
                    value
                }
            ]
        }
    };
}

test("preserves original finding count", () => {
    assert.equal(parseFindingCount(createCBOM("61")), 61);
});

test("preserves zero findings", () => {
    assert.equal(parseFindingCount(createCBOM("0")), 0);
});

test("missing metadata remains unknown", () => {
    assert.equal(parseFindingCount({}), null);
});

test("rejects invalid finding counts", () => {
    for (const value of ["", "-1", "1.5", "abc", null, true, "9007199254740992"]) {
        assert.throws(() => parseFindingCount(createCBOM(value)));
    }
});

test("rejects duplicate finding counts", () => {
    const cbom = createCBOM("61");

    cbom.metadata.properties.push({
        name: "cryptobom-guard:finding_count",
        value: "66"
    });

    assert.throws(() => parseFindingCount(cbom));
});

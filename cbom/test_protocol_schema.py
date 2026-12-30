import json
import unittest
from pathlib import Path

from generator import generate_cbom
from jsonschema import Draft7Validator
from referencing import Registry, Resource


class TestProtocolSchema(unittest.TestCase):

    def setUp(self):
        base = Path(__file__).resolve().parent

        self.schema = json.loads(
            (base / "schemas" / "bom-1.6.schema.json")
            .read_text(encoding="utf-8")
        )

        spdx_schema = json.loads(
            (base / "schemas" / "spdx.schema.json")
            .read_text(encoding="utf-8")
        )

        registry = Registry()

        for protocol in ["http", "https"]:
            registry = registry.with_resource(
                f"{protocol}://cyclonedx.org/schema/spdx.schema.json",
                Resource.from_contents(spdx_schema)
            )

        self.validator = Draft7Validator(
            self.schema,
            registry=registry,
            format_checker=Draft7Validator.FORMAT_CHECKER
        )

        self.findings = json.loads(
            (base / "sample-inputs" / "protocol-findings.json")
            .read_text(encoding="utf-8")
        )["findings"]

    def test_protocol_cbom_schema(self):
        cbom = generate_cbom(self.findings)
        self.validator.validate(cbom)

    def test_protocol_component_count(self):
        cbom = generate_cbom(self.findings)
        self.assertEqual(len(cbom["components"]), 2)

    def test_protocol_asset_types(self):
        cbom = generate_cbom(self.findings)

        for component in cbom["components"]:
            self.assertEqual(
                component["cryptoProperties"]["assetType"],
                "protocol"
            )

    def test_invalid_asset_type_rejected(self):
        cbom = generate_cbom(self.findings)

        cbom["components"][0]["cryptoProperties"]["assetType"] = (
            "invalid-type"
        )

        self.assertFalse(self.validator.is_valid(cbom))


if __name__ == "__main__":
    unittest.main(verbosity=2)

import unittest
import json
from pathlib import Path
from collections import Counter

from cbom_engine import load_multiple_findings
from validator import validate_finding
from processor import remove_duplicates, classify_algorithm
from generator import generate_cbom
from jsonschema import Draft7Validator
from referencing import Registry, Resource


class TestActualScannerIntegration(unittest.TestCase):

    @classmethod
    def setUpClass(cls):
        base = Path(__file__).resolve().parent

        cls.findings = load_multiple_findings([
            base / "fixtures" / "member1-ast-findings.json",
            base / "fixtures" / "member3-tls-findings.json",
        ])

        schema = json.loads(
            (base / "schemas" / "bom-1.6.schema.json")
            .read_text(encoding="utf-8")
        )

        spdx = json.loads(
            (base / "schemas" / "spdx.schema.json")
            .read_text(encoding="utf-8")
        )

        registry = Registry()

        for protocol in ["http", "https"]:
            registry = registry.with_resource(
                f"{protocol}://cyclonedx.org/schema/spdx.schema.json",
                Resource.from_contents(spdx)
            )

        cls.schema_validator = Draft7Validator(
            schema,
            registry=registry,
            format_checker=Draft7Validator.FORMAT_CHECKER
        )

    def test_total_findings(self):
        self.assertEqual(len(self.findings), 48)

    def test_source_distribution(self):
        sources = Counter(f["source"] for f in self.findings)
        self.assertEqual(sources, {"static": 47, "tls": 1})

    def test_every_finding_valid(self):
        for index, finding in enumerate(self.findings):
            with self.subTest(index=index):
                valid, message = validate_finding(finding)
                self.assertTrue(valid, message)

    def test_no_duplicates(self):
        self.assertEqual(len(remove_duplicates(self.findings)), 48)

    def test_duplicate_input_handling(self):
        repeated = self.findings + self.findings
        self.assertEqual(len(remove_duplicates(repeated)), 48)

    def test_algorithm_classification(self):
        categories = Counter(
            classify_algorithm(f["algorithm"])
            for f in self.findings
        )

        self.assertEqual(categories, {
            "informational": 20,
            "symmetric": 9,
            "hash": 8,
            "asymmetric": 8,
            "configuration": 1,
            "protocol": 2,
        })

    def test_combined_cbom_generation(self):
        cbom = generate_cbom(self.findings)
        self.assertEqual(cbom["bomFormat"], "CycloneDX")
        self.assertEqual(cbom["specVersion"], "1.6")

    def test_schema_validation(self):
        cbom = generate_cbom(self.findings)
        self.schema_validator.validate(cbom)

    def test_unique_component_references(self):
        cbom = generate_cbom(self.findings)
        refs = [c["bom-ref"] for c in cbom["components"]]
        self.assertGreater(len(refs), 0)
        self.assertEqual(len(refs), len(set(refs)))


if __name__ == "__main__":
    unittest.main(verbosity=2)

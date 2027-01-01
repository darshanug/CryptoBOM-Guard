import json
from pathlib import Path
from jsonschema import Draft7Validator
from referencing import Registry, Resource

base_path = Path(__file__).parent
schema_path = base_path / "schemas"

with open(schema_path / "bom-1.6.schema.json",
          encoding="utf-8") as file:
    schema = json.load(file)

with open(schema_path / "spdx.schema.json",
          encoding="utf-8") as file:
    spdx_schema = json.load(file)

registry = Registry()

for protocol in ["http", "https"]:
    registry = registry.with_resource(
        f"{protocol}://cyclonedx.org/schema/spdx.schema.json",
        Resource.from_contents(spdx_schema)
    )

with open(base_path / "cbom-output.json",
          encoding="utf-8") as file:
    cbom = json.load(file)

validator = Draft7Validator(
    schema,
    registry=registry,
    format_checker=Draft7Validator.FORMAT_CHECKER
)

errors = list(validator.iter_errors(cbom))

if not errors:
    print("SUCCESS: Valid CycloneDX 1.6 CBOM")
else:
    print("FAILED: Schema validation errors")

    for error in errors:
        print("Location:", list(error.absolute_path))
        print("Error:", error.message)

    raise SystemExit(1)
